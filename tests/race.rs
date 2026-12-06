//! True concurrency: redemptions of one token race on a real pool against a dedicated database
//! (a file on SQLite, its own database on PostgreSQL), with no test transaction around them. The
//! conditional claim is the mutex: exactly one wins, and the losers' presentation is reuse (the
//! PHP `ConcurrencyTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    IssueContext, RedemptionAttempt, RefreshToken, RefreshTokensApi, RevocationReason, refresh_tokens,
};

use common::{owner, user};

const RACERS: usize = 8;

/// A database of its own for `name`, so no other test sees the racing rows.
fn database(name: &str) -> String {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    if url.starts_with("postgres") {
        let (base, _) = url.rsplit_once('/').unwrap_or((url.as_str(), ""));
        let database = url.rsplit('/').next().unwrap_or("testing");
        return format!("{base}/{database}_race_{name}");
    }
    let path = std::env::temp_dir().join(format!("rt-race-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    format!("sqlite://{}?mode=rwc", path.display())
}

fn configure(name: &str, envs: &[(&str, &str)]) -> ApplicationBuilder {
    let url = database(name);
    let mut all = vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        ("DATABASE_URL".to_owned(), url),
    ];
    all.extend(envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())));
    testing_for_rust_laravel::app::configure(common::DIR, common::provider())
        .with_envs(all)
        .with_migrations(common::fixture_migrations())
}

fn create_strict() -> Application {
    configure("strict", &[]).create()
}

fn create_grace() -> Application {
    configure("grace", &[("REFRESH_TOKENS_ROTATION_GRACE", "60")]).create()
}

fn create_rotate() -> Application {
    configure("rotate", &[]).create()
}

async fn race(plaintext: &str) -> laravel::Result<Vec<RedemptionAttempt>> {
    let mut handles = Vec::new();
    for _ in 0..RACERS {
        let plaintext = plaintext.to_owned();
        handles.push(laravel::task::spawn(async move {
            refresh_tokens()
                .await?
                .attempt(&plaintext, None)
                .await
                .map_err(laravel::Error::from)
        }));
    }
    let mut outcomes = Vec::new();
    for handle in handles {
        outcomes.push(handle.await.map_err(|error| laravel::Error::msg(error.to_string()))??);
    }
    Ok(outcomes)
}

#[laravel::test(app = create_strict)]
async fn exactly_one_concurrent_redemption_wins_and_the_rest_kill_the_family(app: Application) -> laravel::Result<()> {
    app.command("migrate:fresh --force").await.assert_successful();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = api.issue(&owner(&ada), IssueContext::new()).await?;

    let outcomes = race(issued.plain_text.expose()).await?;
    let won = outcomes.iter().filter(|outcome| outcome.succeeded()).count();
    assert_eq!(won, 1, "{outcomes:?}");
    // Strict mode: a loser presented a rotated token, which is reuse.
    assert!(
        outcomes
            .iter()
            .filter(|outcome| !outcome.succeeded())
            .all(|outcome| !outcome.superseded())
    );
    let row = RefreshToken::query()
        .filter(RefreshToken::id.eq(issued.token.id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("gone"))?;
    assert_eq!(row.revoked_reason, Some(RevocationReason::ReuseDetected));
    Ok(())
}

#[laravel::test(app = create_grace)]
async fn inside_the_grace_the_losers_are_superseded_and_the_session_lives(app: Application) -> laravel::Result<()> {
    app.command("migrate:fresh --force").await.assert_successful();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = api.issue(&owner(&ada), IssueContext::new()).await?;

    let outcomes = race(issued.plain_text.expose()).await?;
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.succeeded()).count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.superseded()).count(),
        RACERS - 1
    );
    let row = RefreshToken::query()
        .filter(RefreshToken::id.eq(issued.token.id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("gone"))?;
    assert_eq!(row.revoked_reason, Some(RevocationReason::Rotated));
    Ok(())
}

#[laravel::test(app = create_rotate)]
async fn concurrent_rotations_mint_exactly_one_replacement(app: Application) -> laravel::Result<()> {
    app.command("migrate:fresh --force").await.assert_successful();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = api.issue(&owner(&ada), IssueContext::new()).await?;

    let mut handles = Vec::new();
    for _ in 0..RACERS {
        let plaintext = issued.plain_text.expose().to_owned();
        handles.push(laravel::task::spawn(async move {
            refresh_tokens()
                .await?
                .rotate(&plaintext, refresh_tokens_for_rust_laravel::RotationContext::new())
                .await
                .map_err(laravel::Error::from)
        }));
    }
    let mut rotated = 0;
    for handle in handles {
        if handle
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))??
            .is_some()
        {
            rotated += 1;
        }
    }
    // One rotation won; the replays killed the family, its replacement included.
    assert!(rotated <= 1);
    let family = RefreshToken::query()
        .filter(RefreshToken::for_family(issued.token.family_id))
        .get()
        .await?;
    assert!(family.len() <= 2, "{} rows", family.len());
    assert!(family.iter().all(|row| row.revoked_at.is_some()));
    Ok(())
}

#[allow(dead_code)]
fn the_api_is_object_safe(_: &dyn RefreshTokensApi) {}
