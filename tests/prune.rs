//! Pruning: the retention window, its one-day floor, and the `refresh-tokens:prune` command (the
//! PHP `PruneTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use refresh_tokens_for_rust_laravel::{
    InvalidTokenConfiguration, IssueContext, RefreshToken, RefreshTokensError, RevocationReason, refresh_tokens,
};

use common::{owner, user};

#[laravel::test(app = common::create)]
async fn prunes_rows_dead_past_the_window_and_keeps_live_ones(app: Application) -> laravel::Result<()> {
    let api = refresh_tokens().await?;
    let ada = owner(&user("Ada").await?);
    let old_revoked = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(old_revoked.plain_text.expose(), RevocationReason::Logout)
        .await?;
    let old_expired = api.issue(&ada, IssueContext::new().ttl(60)).await?;
    let mut trashed = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(trashed.plain_text.expose(), RevocationReason::Logout)
        .await?;
    trashed.token.trash().await?;

    app.travel(31.days());
    let active = api.issue(&ada, IssueContext::new()).await?;
    let recently_revoked = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(recently_revoked.plain_text.expose(), RevocationReason::Logout)
        .await?;

    // Soft-deleted dead rows go too: the prune is a force delete.
    assert_eq!(api.prune(None).await?, 3);
    let ids: Vec<i64> = RefreshToken::query().get().await?.iter().map(|row| row.id).collect();
    assert!(ids.contains(&active.token.id) && ids.contains(&recently_revoked.token.id));
    assert!(!ids.contains(&old_revoked.token.id) && !ids.contains(&old_expired.token.id));
    assert!(!ids.contains(&trashed.token.id));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn honours_an_explicit_window_and_refuses_one_under_a_day(app: Application) -> laravel::Result<()> {
    let api = refresh_tokens().await?;
    let ada = owner(&user("Ada").await?);
    let revoked = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(revoked.plain_text.expose(), RevocationReason::Logout)
        .await?;
    app.travel(2.hours());

    for days in [0, -1] {
        let refused = api.prune(Some(days)).await;
        assert!(matches!(
            refused,
            Err(RefreshTokensError::InvalidTokenConfiguration(
                InvalidTokenConfiguration::InvalidPruneWindow { minimum: 1, .. }
            ))
        ));
    }
    assert_eq!(RefreshToken::query().count().await?, 1);

    app.travel(2.days());
    assert_eq!(api.prune(Some(1)).await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_command_prunes_and_refuses_a_bad_window(app: Application) -> laravel::Result<()> {
    let api = refresh_tokens().await?;
    let ada = owner(&user("Ada").await?);
    let revoked = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(revoked.plain_text.expose(), RevocationReason::Logout)
        .await?;
    app.travel(3.days());

    for bad in ["0", "-1", "abc", "1.5", "+2"] {
        app.command(&format!("refresh-tokens:prune --days={bad}"))
            .await
            .assert_exit_code(1)
            .assert_error_output_contains(
                "The --days option must be an integer of at least 1 to preserve reuse-detection evidence.",
            );
    }
    assert_eq!(RefreshToken::query().count().await?, 1);

    app.command("refresh-tokens:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 refresh token(s).");
    app.command("refresh-tokens:prune --days=2")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 1 refresh token(s).");
    assert_eq!(RefreshToken::query().count().await?, 0);
    Ok(())
}
