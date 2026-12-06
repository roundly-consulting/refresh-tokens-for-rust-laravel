//! The test doubles: `RefreshTokensFake` (performs and records) and `FakeAccessTokenRevoker`
//! (the PHP `FakeTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    DeviceData, FakeAccessTokenRevoker, HasRefreshTokens, IssueContext, Operation, RedemptionFailure, RefreshTokensApi,
    RefreshTokensFake, RevocationReason, RotationContext, refresh_tokens, session, sessions,
};

use common::{owner, user};

fn fake(app: &Application) -> Arc<RefreshTokensFake> {
    let fake = Arc::new(RefreshTokensFake::new());
    app.swap_as(fake.clone() as Arc<dyn RefreshTokensApi>);
    fake
}

#[laravel::test(app = common::create_grace)]
async fn records_every_call_and_still_performs_it(app: Application) -> laravel::Result<()> {
    let fake = fake(&app);
    fake.assert_nothing_issued();
    fake.assert_nothing_redeemed();
    fake.assert_nothing_rotated();
    fake.assert_nothing_revoked();
    fake.assert_nothing_enriched();
    fake.assert_nothing_pruned();
    fake.assert_nothing_superseded();

    let ada = user("Ada").await?;
    let bob = user("Bob").await?;
    let me = owner(&ada);
    let api = refresh_tokens().await?;

    let issued = api
        .issue(
            &me,
            IssueContext::new().access_reference("acc-a").ip_address("10.0.0.1"),
        )
        .await?;
    fake.assert_issued(Some(&me), None);
    fake.assert_issued(
        Some(&me),
        Some(&|context: &IssueContext| context.ip_address.as_deref() == Some("10.0.0.1")),
    );
    let by_trait = ada.issue_refresh_token(IssueContext::new()).await?;

    // Still real: the token redeems.
    let rotated = api
        .rotate(issued.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    fake.assert_rotated(Some(&me));
    fake.assert_nothing_redeemed();

    assert!(api.attempt(issued.plain_text.expose(), None).await?.superseded());
    fake.assert_superseded();
    assert!(api.redeem("unknown", None).await?.is_none());
    let failed = fake
        .recorded()
        .into_iter()
        .rfind(|recorded| recorded.operation == Operation::Redeem);
    assert!(failed.is_some_and(|recorded| recorded.owner.is_none() && recorded.count == 0));
    assert!(api.redeem(by_trait.plain_text.expose(), None).await?.is_some());
    fake.assert_redeemed(Some(&me));
    let attempts: Vec<_> = fake
        .recorded()
        .into_iter()
        .filter_map(|recorded| recorded.failure)
        .collect();
    assert_eq!(attempts, vec![RedemptionFailure::Superseded]);

    // Revokes, through every entry point.
    assert!(
        api.revoke(rotated.new_refresh_token.plain_text.expose(), RevocationReason::Logout)
            .await?
    );
    fake.assert_revoked(Some(&me), Some(RevocationReason::Logout));
    assert!(!api.revoke("unknown", RevocationReason::Logout).await?);
    sessions(&me).revoke_all(RevocationReason::LogoutAll).await?;
    fake.assert_revoked(Some(&me), Some(RevocationReason::LogoutAll));
    ada.revoke_other_sessions(None).await?;
    ada.revoke_session(&issued.token.family_id.to_string(), RevocationReason::Logout)
        .await?;
    sessions(&me)
        .revoke_all_except(None, RevocationReason::Security)
        .await?;
    fake.assert_revoked(None, Some(RevocationReason::Security));

    let bobs = api.issue(&owner(&bob), IssueContext::new()).await?;
    session(bobs.token.id)
        .enrich(DeviceData::new().browser("Firefox"), None)
        .await?;
    fake.assert_enriched(Some(&owner(&bob)));
    session(&bobs.token).revoke(RevocationReason::Manual).await?;
    fake.assert_revoked(Some(&owner(&bob)), Some(RevocationReason::Manual));

    api.prune(None).await?;
    fake.assert_pruned();
    app.command("refresh-tokens:prune").await.assert_successful();
    assert_eq!(
        fake.recorded()
            .iter()
            .filter(|recorded| recorded.operation == Operation::Prune)
            .count(),
        2
    );

    // A call that throws isn't recorded.
    let before = fake.recorded().len();
    assert!(api.prune(Some(0)).await.is_err());
    assert!(api.issue(&me, IssueContext::new().ttl(0)).await.is_err());
    assert_eq!(fake.recorded().len(), before);
    Ok(())
}

#[test]
#[should_panic(expected = "Expected a matching refresh token to be issued for [user#7], but none was.")]
fn a_missing_issue_fails_with_the_php_message() {
    RefreshTokensFake::new().assert_issued(
        Some(&package_toolkit_for_rust_laravel::reference::ModelRef::new("user", 7)),
        None,
    );
}

#[test]
#[should_panic(expected = "Expected a revoke with reason [logout_all], but none was recorded.")]
fn a_missing_revoke_fails_with_the_php_message() {
    RefreshTokensFake::new().assert_revoked(None, Some(RevocationReason::LogoutAll));
}

#[test]
#[should_panic(expected = "Expected refresh tokens to be pruned, but prune() was never called.")]
fn a_missing_prune_fails_with_the_php_message() {
    RefreshTokensFake::new().assert_pruned();
}

#[test]
#[should_panic(expected = "Expected a refresh token to be found superseded, but none was.")]
fn a_missing_supersede_fails_with_the_php_message() {
    RefreshTokensFake::new().assert_superseded();
}

#[test]
#[should_panic(expected = "Expected a refresh token to be redeemed, but none was.")]
fn a_missing_redeem_fails() {
    RefreshTokensFake::new().assert_redeemed(None);
}

#[test]
#[should_panic(expected = "Expected a refresh token to be rotated, but none was.")]
fn a_missing_rotation_fails() {
    RefreshTokensFake::new().assert_rotated(None);
}

#[test]
#[should_panic(expected = "Expected a session to be enriched, but none was.")]
fn a_missing_enrich_fails() {
    RefreshTokensFake::new().assert_enriched(None);
}

#[laravel::test(app = common::create)]
async fn recorded_calls_fail_the_nothing_asserts(app: Application) -> laravel::Result<()> {
    let fake = fake(&app);
    let ada = user("Ada").await?;
    let issued = refresh_tokens().await?.issue(&owner(&ada), IssueContext::new()).await?;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fake.assert_nothing_issued()));
    let message = caught
        .err()
        .and_then(|payload| payload.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    assert_eq!(message, "Expected nothing to be issued, but 1 call(s) were recorded.");
    refresh_tokens().await?.redeem(issued.plain_text.expose(), None).await?;
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fake.assert_nothing_redeemed())).is_err());
    Ok(())
}

#[test]
fn the_fake_revoker_records_and_asserts() {
    let revoker = FakeAccessTokenRevoker::new();
    revoker.assert_nothing_revoked();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap_or_else(|error| panic!("{error}"));
    runtime
        .block_on(refresh_tokens_for_rust_laravel::AccessTokenRevoker::revoke(
            &revoker, "jti-1",
        ))
        .unwrap_or_else(|error| panic!("{error}"));
    revoker.assert_revoked("jti-1");
    revoker.assert_not_revoked("jti-2");
    revoker.assert_revoked_count(1);
    assert_eq!(revoker.revoked(), vec!["jti-1".to_owned()]);

    for (check, expected) in [
        (
            Box::new(|| revoker.assert_revoked("jti-2")) as Box<dyn Fn()>,
            "Expected access reference [jti-2] to be revoked, but it was not.",
        ),
        (
            Box::new(|| revoker.assert_not_revoked("jti-1")),
            "Expected access reference [jti-1] not to be revoked, but it was.",
        ),
        (
            Box::new(|| revoker.assert_nothing_revoked()),
            "Expected no access references to be revoked, but 1 were.",
        ),
        (
            Box::new(|| revoker.assert_revoked_count(2)),
            "Expected 2 access reference(s) to be revoked, but 1 were.",
        ),
    ] {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(check));
        let message = caught
            .err()
            .and_then(|payload| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert_eq!(message, expected);
    }
}
