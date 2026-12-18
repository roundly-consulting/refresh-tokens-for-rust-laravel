//! Host fixtures: users and API clients as token owners (and an unregistered guest type), and
//! the test application.

#![allow(dead_code)]

use laravel::foundation::ApplicationBuilder;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use refresh_tokens_for_rust_laravel::{HasRefreshTokens, RefreshTokensServiceProvider, SoftDeletable};

laravel::db::migrations!(pub fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

#[model(table = "users", morph = "user")]
pub struct User {
    pub id: i64,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub deleted_at: Option<Timestamp>,
}

impl HasRefreshTokens for User {}

impl SoftDeletable for User {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

#[model(table = "clients", morph = "client")]
pub struct Client {
    pub id: i64,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasRefreshTokens for Client {}
impl SoftDeletable for Client {}

/// A model that implements the trait but is never registered on the provider.
#[model(table = "guests", morph = "guest")]
pub struct Guest {
    pub id: i64,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasRefreshTokens for Guest {}
impl SoftDeletable for Guest {}

/// The provider with both owner types.
pub fn provider() -> RefreshTokensServiceProvider {
    RefreshTokensServiceProvider::new().owner::<User>().owner::<Client>()
}

/// The database environment: `DB_CONNECTION` / `DATABASE_URL` pass through (the PostgreSQL leg).
pub fn database_env() -> Vec<(String, String)> {
    vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        (
            "DATABASE_URL".to_owned(),
            std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
        ),
    ]
}

/// The test application with extra environment.
pub fn configure_with(envs: &[(&str, &str)]) -> ApplicationBuilder {
    let mut all = database_env();
    all.extend(envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())));
    testing_for_rust_laravel::app::configure(DIR, provider())
        .with_envs(all)
        .with_migrations(fixture_migrations())
        .refresh_database()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(&[])
}

pub fn create() -> Application {
    configure().create()
}

/// Whether the tests run on MySQL (`DB_CONNECTION=mysql`).
pub fn on_mysql() -> bool {
    std::env::var("DB_CONNECTION").is_ok_and(|connection| connection == "mysql")
}

/// The test application for a test that runs DDL. MySQL commits the test's transaction (and drops
/// its savepoints) at the first DDL statement, so there the test runs on a database of its own
/// (`<database>_<name>`), without the test transaction; [`fresh`] migrates it.
pub fn create_for_ddl(provider: RefreshTokensServiceProvider, name: &str) -> Application {
    let builder = testing_for_rust_laravel::app::configure(DIR, provider)
        .with_envs(database_env())
        .with_migrations(fixture_migrations());
    if !on_mysql() {
        return builder.refresh_database().create();
    }
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let (base, database) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
    builder
        .with_envs([("DATABASE_URL", format!("{base}/{database}_{name}"))])
        .create()
}

/// Migrates a [`create_for_ddl`] database afresh where no test transaction resets it (MySQL).
pub async fn fresh(app: &Application) {
    if on_mysql() {
        app.command("migrate:fresh --force").await.assert_successful();
    }
}

/// A 60-second rotation grace.
pub fn create_grace() -> Application {
    configure_with(&[("REFRESH_TOKENS_ROTATION_GRACE", "60")]).create()
}

pub async fn user(name: &str) -> laravel::Result<User> {
    create!(User { name: name }).await
}

pub async fn client(name: &str) -> laravel::Result<Client> {
    create!(Client { name: name }).await
}

pub fn owner<M: HasRefreshTokens>(model: &M) -> ModelRef {
    model.refresh_token_owner()
}

/// Whether the suite runs on SQLite (the golden-producing driver).
pub fn on_sqlite() -> laravel::Result<bool> {
    Ok(laravel::db::default_connection()?.driver() == laravel::db::Driver::Sqlite)
}
