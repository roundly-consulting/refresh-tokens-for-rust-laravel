//! An owner model on a named connection: its existence check reads that connection, as PHP's
//! `morphTo` resolves the owner through its own model.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
#![allow(missing_docs)]

mod common;

use laravel::config::database::ConnectionConfig;
use laravel::db::{self, values};
use laravel::model::model;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use refresh_tokens_for_rust_laravel::{HasRefreshTokens, IssueContext, RotationContext, SoftDeletable, refresh_tokens};

/// A user stored on a second connection.
#[model(table = "users", morph = "remote_user", connection = "tenant")]
pub struct RemoteUser {
    pub id: i64,
    #[default]
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub deleted_at: Option<Timestamp>,
}

impl HasRefreshTokens for RemoteUser {}

impl SoftDeletable for RemoteUser {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

fn create() -> Application {
    common::create_for_ddl(common::provider().owner::<RemoteUser>(), "refresh_tokens_connections")
}

/// A second database with every table: in memory on SQLite, a database of its own on PostgreSQL
/// and MySQL.
async fn tenant(app: &Application) -> laravel::Result<()> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(base) if !common::on_sqlite()? => {
            // Outside the test's transaction: CREATE DATABASE can't run inside one.
            let admin = laravel::db::manager().connect(ConnectionConfig::new(base.clone()))?;
            // `with (force)` is PostgreSQL's; MySQL drops a database other sessions still use.
            let drop = if common::on_mysql() {
                "drop database if exists refresh_tokens_tenant"
            } else {
                "drop database if exists refresh_tokens_tenant with (force)"
            };
            admin.query(drop).statement().await?;
            admin.query("create database refresh_tokens_tenant").statement().await?;
            let (server, _) = base.rsplit_once('/').expect("a database URL");
            format!("{server}/refresh_tokens_tenant")
        }
        _ => "sqlite::memory:".to_owned(),
    };
    laravel::db::manager().add_connection("tenant", ConnectionConfig::new(url));
    app.command("migrate --database=tenant --force")
        .await
        .assert_successful();
    Ok(())
}

#[laravel::test(app = create)]
async fn an_owner_on_another_connection_rotates(app: Application) -> laravel::Result<()> {
    common::fresh(&app).await;
    tenant(&app).await?;
    db::table("users")
        .connection("tenant")
        .insert(values! { id: 77_i64, name: "Ada" })
        .await?;
    let ada = RemoteUser::query().find(77_i64).await?.expect("the tenant's user");
    let api = refresh_tokens().await?;
    let issued = api.issue(&ada.refresh_token_owner(), IssueContext::new()).await?;
    let rotated = api.rotate(issued.plain_text.expose(), RotationContext::new()).await?;
    assert!(rotated.is_some(), "the owner exists on its own connection");
    Ok(())
}
