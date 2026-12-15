//! Redeeming and rotating: the one-winner claim, `attempt()`'s Superseded/Refused, reuse
//! detection, the rotation grace and owner-type scoping (the PHP `RotationTest`,
//! `RedemptionAttemptTest`, `ReuseDetectionTest`, `OwnerScopedRedeemTest` and
//! `PolymorphicOwnerTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use refresh_tokens_for_rust_laravel::{
    AccessTokenRevoker, FakeAccessTokenRevoker, InvalidTokenConfiguration, IssueContext, NewRefreshToken,
    RedemptionAttempt, RedemptionFailure, RefreshToken, RefreshTokenIssued, RefreshTokenRedeemed,
    RefreshTokenReuseDetected, RefreshTokensApi, RefreshTokensError, RevocationReason, RotationContext, TokenHash,
    refresh_tokens,
};

use common::{Client, User, client, owner, user};

fn revoker(app: &Application) -> Arc<FakeAccessTokenRevoker> {
    let revoker = Arc::new(FakeAccessTokenRevoker::new());
    app.swap_as(revoker.clone() as Arc<dyn AccessTokenRevoker>);
    revoker
}

async fn fresh(row: &RefreshToken) -> laravel::Result<RefreshToken> {
    RefreshToken::query()
        .filter(RefreshToken::id.eq(row.id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("the row is gone"))
}

async fn issue(api: &Arc<dyn RefreshTokensApi>, user: &User, reference: &str) -> laravel::Result<NewRefreshToken> {
    Ok(api
        .issue(&owner(user), IssueContext::new().access_reference(reference))
        .await?)
}

async fn rotate(
    api: &Arc<dyn RefreshTokensApi>,
    token: &NewRefreshToken,
    reference: &str,
) -> laravel::Result<NewRefreshToken> {
    Ok(api
        .rotate(
            token.plain_text.expose(),
            RotationContext::new().access_reference(reference),
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?
        .new_refresh_token)
}

#[laravel::test(app = common::create)]
async fn redeems_once_returning_the_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;

    let result = api
        .redeem(issued.plain_text.expose(), None)
        .await?
        .ok_or_else(|| laravel::Error::msg("not redeemed"))?;
    assert_eq!(result.owner, owner(&ada));
    assert_eq!(result.family_id, issued.token.family_id);
    assert_eq!(result.redeemed_token.revoked_reason, Some(RevocationReason::Rotated));
    let model: Option<User> = result.owner_model().await?;
    assert_eq!(model.map(|model| model.id), Some(ada.id));
    let wrong_type: Option<Client> = result.owner_model().await?;
    assert!(wrong_type.is_none());

    let row = fresh(&issued.token).await?;
    assert!(row.revoked_at.is_some());
    assert_eq!(row.revoked_reason, Some(RevocationReason::Rotated));

    // A second redeem, an unknown token: nothing.
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_none());
    assert!(api.redeem("unknown-token", None).await?.is_none());
    events.assert_dispatched_times::<RefreshTokenRedeemed>(1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_expired_token_is_refused_without_a_family_kill(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let expired = api
        .issue(&owner(&ada), IssueContext::new().ttl(60).access_reference("acc-a"))
        .await?;
    let sibling = api
        .issue(
            &owner(&ada),
            IssueContext::new()
                .family_id(expired.token.family_id.to_string())
                .access_reference("acc-b"),
        )
        .await?;
    app.travel(2.minutes());

    assert!(matches!(
        api.attempt(expired.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));
    assert!(fresh(&sibling.token).await?.revoked_at.is_none());
    revoker.assert_nothing_revoked();
    events.assert_not_dispatched::<RefreshTokenReuseDetected>();
    events.assert_not_dispatched::<RefreshTokenRedeemed>();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn rotates_into_the_same_family(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = api
        .issue(
            &owner(&ada),
            IssueContext::new()
                .ip_address("10.0.0.1")
                .user_agent("Old/1")
                .access_reference("acc-a"),
        )
        .await?;
    refresh_tokens_for_rust_laravel::session(issued.token.id)
        .enrich(
            refresh_tokens_for_rust_laravel::DeviceData::new()
                .browser("Firefox")
                .device_type(refresh_tokens_for_rust_laravel::DeviceType::Mobile)
                .bot(false),
            Some(
                refresh_tokens_for_rust_laravel::LocationData::new()
                    .country("Slovakia")
                    .country_code("SK"),
            ),
        )
        .await?;
    let events_before = events.dispatched::<RefreshTokenIssued>().len();

    let rotated = api
        .rotate(
            issued.plain_text.expose(),
            RotationContext::new()
                .access_reference("acc-b")
                .ip_address("10.0.0.2")
                .ttl(300),
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    let replacement = &rotated.new_refresh_token.token;

    assert_eq!(rotated.owner, owner(&ada));
    assert_eq!(rotated.redeemed_family_id, issued.token.family_id);
    assert_eq!(replacement.family_id, issued.token.family_id);
    assert_ne!(rotated.new_refresh_token.plain_text, issued.plain_text);
    assert_eq!(replacement.ip_address.as_deref(), Some("10.0.0.2"));
    assert_eq!(replacement.user_agent.as_deref(), Some("Old/1"));
    assert_eq!(replacement.browser.as_deref(), Some("Firefox"));
    assert_eq!(replacement.device_type.as_deref(), Some("mobile"));
    assert_eq!(replacement.is_bot, Some(false));
    assert_eq!(replacement.country_code.as_deref(), Some("SK"));
    assert_eq!(
        replacement.family_started_at,
        fresh(&issued.token).await?.family_started_at
    );
    assert!(replacement.expires_at <= laravel::now().timestamp() + laravel::time::SignedDuration::from_secs(300));
    events.assert_dispatched_times::<RefreshTokenRedeemed>(1);
    assert_eq!(events.dispatched::<RefreshTokenIssued>().len(), events_before + 1);

    assert!(api.rotate("unknown", RotationContext::new()).await?.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn inherits_from_the_newest_family_row(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let root = issue(&api, &ada, "acc-a").await?;
    let mut newer = api
        .issue(
            &owner(&ada),
            IssueContext::new().family_id(root.token.family_id.to_string()),
        )
        .await?;
    update!(newer.token { browser: Some("Newest".to_owned()) }).await?;

    let next = api
        .issue(
            &owner(&ada),
            IssueContext::new().family_id(root.token.family_id.to_string()),
        )
        .await?;
    assert_eq!(next.token.browser.as_deref(), Some("Newest"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn refuses_bad_input_before_spending_the_token(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;

    assert!(
        api.rotate(issued.plain_text.expose(), RotationContext::new().ttl(0))
            .await
            .is_err()
    );
    assert!(
        api.rotate(
            issued.plain_text.expose(),
            RotationContext::new().access_reference("x".repeat(65))
        )
        .await
        .is_err()
    );
    // An IP wider than the 45-byte column (a raw forwarded-for chain) would fail the insert on
    // PostgreSQL after the claim.
    assert!(matches!(
        api.rotate(
            issued.plain_text.expose(),
            RotationContext::new().ip_address("1".repeat(46))
        )
        .await,
        Err(RefreshTokensError::InvalidTokenConfiguration(
            InvalidTokenConfiguration::IpAddressTooLong {
                length: 46,
                maximum: 45
            }
        ))
    ));
    assert!(
        api.issue(&common::owner(&ada), IssueContext::new().ip_address("1".repeat(46)))
            .await
            .is_err()
    );
    // Still usable.
    assert!(fresh(&issued.token).await?.is_usable());
    assert!(
        api.rotate(issued.plain_text.expose(), RotationContext::new())
            .await?
            .is_some()
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_owner_gone_is_claimed_and_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let api = refresh_tokens().await?;
    let mut ada = user("Ada").await?;
    let first = issue(&api, &ada, "acc-a").await?;
    let second = issue(&api, &ada, "acc-b").await?;

    // Soft-deleted: PHP's morphTo doesn't resolve a trashed owner.
    let now = laravel::now().timestamp();
    update!(ada { deleted_at: Some(now) }).await?;
    assert!(api.redeem(first.plain_text.expose(), None).await?.is_none());
    assert!(fresh(&first.token).await?.revoked_at.is_some());

    // Deleted for good.
    ada.delete().await?;
    assert!(matches!(
        api.attempt(second.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));
    assert!(fresh(&second.token).await?.revoked_at.is_some());
    events.assert_not_dispatched::<RefreshTokenRedeemed>();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn reuse_of_a_rotated_token_kills_the_family(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    let b = rotate(&api, &a, "acc-b").await?;
    let other = issue(&api, &ada, "acc-other").await?;

    assert!(matches!(
        api.attempt(a.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));

    let b_row = fresh(&b.token).await?;
    assert_eq!(b_row.revoked_reason, Some(RevocationReason::ReuseDetected));
    assert_eq!(
        fresh(&a.token).await?.revoked_reason,
        Some(RevocationReason::ReuseDetected)
    );
    revoker.assert_revoked("acc-b");
    revoker.assert_not_revoked("acc-other");
    assert!(fresh(&other.token).await?.is_usable());
    events.assert_dispatched_where::<RefreshTokenReuseDetected>(|event| {
        event.family_id == a.token.family_id && event.owner_id == ada.id && event.revoked_count == 1
    });

    // The thief's replacement is dead too, and a replay of a dead family signals nothing new.
    assert!(api.redeem(b.plain_text.expose(), None).await?.is_none());
    assert!(api.redeem(a.plain_text.expose(), None).await?.is_none());
    events.assert_dispatched_times::<RefreshTokenReuseDetected>(1);
    revoker.assert_revoked_count(1);
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn a_late_duplicate_inside_the_grace_is_superseded(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    let b = rotate(&api, &a, "acc-b").await?;

    let attempt = api.attempt(a.plain_text.expose(), None).await?;
    assert!(attempt.superseded());
    assert_eq!(attempt.failure(), RedemptionFailure::Superseded);
    assert!(attempt.result().is_none());
    assert!(fresh(&b.token).await?.revoked_at.is_none());
    assert!(api.attempt(b.plain_text.expose(), None).await?.succeeded());
    revoker.assert_nothing_revoked();
    events.assert_not_dispatched::<RefreshTokenReuseDetected>();

    // redeem() keeps answering None.
    let c = issue(&api, &ada, "acc-c").await?;
    rotate(&api, &c, "acc-d").await?;
    assert!(api.redeem(c.plain_text.expose(), None).await?.is_none());
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn a_lost_claim_mid_rotation_inside_the_grace_is_superseded(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    // The winner claimed the row; its replacement isn't inserted yet.
    let mut row = a.token.clone();
    update!(row {
        revoked_at: Some(laravel::now().timestamp()),
        revoked_reason: Some(RevocationReason::Rotated),
    })
    .await?;

    assert!(api.attempt(a.plain_text.expose(), None).await?.superseded());
    assert_eq!(fresh(&a.token).await?.revoked_reason, Some(RevocationReason::Rotated));
    revoker.assert_nothing_revoked();
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn inside_the_grace_a_non_rotation_revoke_is_refused(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    for reason in [
        RevocationReason::Logout,
        RevocationReason::LogoutAll,
        RevocationReason::Security,
        RevocationReason::AccountDisabled,
        RevocationReason::Manual,
    ] {
        let a = issue(&api, &ada, "acc-a").await?;
        let other = api
            .issue(
                &owner(&ada),
                IssueContext::new()
                    .family_id(a.token.family_id.to_string())
                    .access_reference("acc-b"),
            )
            .await?;
        let mut row = a.token.clone();
        update!(row {
            revoked_at: Some(laravel::now().timestamp()),
            revoked_reason: Some(reason),
        })
        .await?;
        assert!(matches!(
            api.attempt(a.plain_text.expose(), None).await?,
            RedemptionAttempt::Refused
        ));
        assert!(fresh(&other.token).await?.revoked_at.is_none());
    }
    revoker.assert_nothing_revoked();
    events.assert_not_dispatched::<RefreshTokenReuseDetected>();
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn inside_the_grace_a_dead_session_is_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;

    // Logged out in the meantime.
    let a = issue(&api, &ada, "acc-a").await?;
    let b = rotate(&api, &a, "acc-b").await?;
    assert!(api.revoke(b.plain_text.expose(), RevocationReason::Logout).await?);
    assert!(matches!(
        api.attempt(a.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));

    // Mid-rotation, then sealed by a logout.
    let c = issue(&api, &ada, "acc-c").await?;
    let mut row = c.token.clone();
    update!(row {
        revoked_at: Some(laravel::now().timestamp()),
        revoked_reason: Some(RevocationReason::Rotated),
    })
    .await?;
    api.revoke_all_sessions(&owner(&ada), RevocationReason::LogoutAll)
        .await?;
    assert_eq!(fresh(&c.token).await?.revoked_reason, Some(RevocationReason::LogoutAll));
    assert!(matches!(
        api.attempt(c.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn after_the_grace_a_duplicate_is_reuse(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    app.freeze_second(); // Rows store microseconds; Linux clocks tick in nanoseconds.
    let a = issue(&api, &ada, "acc-a").await?;
    rotate(&api, &a, "acc-b").await?;

    // Exactly at the boundary: still benign.
    app.travel(60.seconds());
    assert!(api.attempt(a.plain_text.expose(), None).await?.superseded());
    revoker.assert_nothing_revoked();

    // One second past it: reuse.
    app.travel(1.second());
    assert!(matches!(
        api.attempt(a.plain_text.expose(), None).await?,
        RedemptionAttempt::Refused
    ));
    revoker.assert_revoked("acc-b");
    events.assert_dispatched_times::<RefreshTokenReuseDetected>(1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_family_spanning_two_owners_stays_split(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let alice = user("Alice").await?;
    let bob = user("Bob").await?;
    let a = issue(&api, &alice, "acc-a").await?;
    rotate(&api, &a, "acc-a2").await?;
    let bobs = RefreshToken::factory()
        .for_owner(&owner(&bob))
        .for_family(a.token.family_id)
        .create()
        .await?;
    let mut bobs_row = bobs.clone();
    update!(bobs_row {
        access_reference: Some(refresh_tokens_for_rust_laravel::AccessReference::new("acc-bob"))
    })
    .await?;

    assert!(api.redeem(a.plain_text.expose(), None).await?.is_none());
    revoker.assert_revoked("acc-a2");
    revoker.assert_not_revoked("acc-bob");
    assert!(fresh(&bobs).await?.is_usable());
    let next = api
        .issue(
            &owner(&bob),
            IssueContext::new().family_id(a.token.family_id.to_string()),
        )
        .await?;
    assert!(next.token.revoked_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn owner_type_scoping(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let acme = client("Acme").await?;
    let users = issue(&api, &ada, "acc-a").await?;

    // A foreign owner type reads as unknown and leaves the token usable.
    assert!(api.redeem(users.plain_text.expose(), Some("client")).await?.is_none());
    assert!(fresh(&users.token).await?.is_usable());

    // A rotated token presented at a foreign endpoint is not reuse.
    let b = rotate(&api, &users, "acc-b").await?;
    assert!(matches!(
        api.attempt(users.plain_text.expose(), Some("client")).await?,
        RedemptionAttempt::Refused
    ));
    assert!(fresh(&b.token).await?.is_usable());

    // A one-call rotation scoped to the owner type.
    assert!(
        api.rotate(b.plain_text.expose(), RotationContext::new().owner_type("client"))
            .await?
            .is_none()
    );
    let rotated = api
        .rotate(b.plain_text.expose(), RotationContext::new().owner_type("user"))
        .await?;
    assert!(rotated.is_some());

    // Polymorphic owners with the same key never cross.
    let clients = api.issue(&owner(&acme), IssueContext::new()).await?;
    assert_eq!(clients.token.owner_type, "client");
    let result = api
        .redeem(clients.plain_text.expose(), None)
        .await?
        .ok_or_else(|| laravel::Error::msg("not redeemed"))?;
    let model: Option<Client> = result.owner_model().await?;
    assert_eq!(model.map(|model| model.id), Some(acme.id));
    Ok(())
}

#[laravel::test(app = common::create_grace)]
async fn a_superseded_token_of_another_owner_type_leaves_no_trace(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    rotate(&api, &a, "acc-b").await?;
    assert!(matches!(
        api.attempt(a.plain_text.expose(), Some("client")).await?,
        RedemptionAttempt::Refused
    ));
    assert!(api.attempt(a.plain_text.expose(), Some("user")).await?.superseded());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn many_sequential_redemptions_have_one_winner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;
    let mut winners = 0;
    for _ in 0..5 {
        if api.redeem(issued.plain_text.expose(), Some("user")).await?.is_some() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    Ok(())
}

fn create_peppered() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_HASH_KEY", "pepper-\u{a0} verbatim  ")]).create()
}

#[laravel::test(app = create_peppered)]
async fn a_pepper_hashes_with_hmac_and_round_trips(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;
    let plain_digest = crypto_for_rust_laravel::hash::Digest::new(crypto_for_rust_laravel::hash::HashAlgorithm::Sha256)
        .hex(issued.plain_text.expose());
    assert_ne!(issued.token.token_hash.expose(), plain_digest);

    // A token minted without the pepper is unknown here.
    let mut foreign = issued.token.clone();
    update!(foreign {
        token_hash: TokenHash::new(plain_digest)
    })
    .await?;
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_none());

    let second = issue(&api, &ada, "acc-b").await?;
    assert!(api.redeem(second.plain_text.expose(), None).await?.is_some());
    Ok(())
}

fn create_blank_pepper() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_HASH_KEY", "   ")]).create()
}

#[laravel::test(app = create_blank_pepper)]
async fn a_whitespace_only_pepper_is_no_pepper(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let issued = issue(&api, &user("Ada").await?, "acc-a").await?;
    assert_eq!(
        issued.token.token_hash.expose(),
        crypto_for_rust_laravel::hash::Digest::new(crypto_for_rust_laravel::hash::HashAlgorithm::Sha256)
            .hex(issued.plain_text.expose())
    );
    Ok(())
}

fn create_sha512() -> Application {
    common::configure_with(&[
        ("REFRESH_TOKENS_HASH_ALGO", "sha512"),
        ("REFRESH_TOKENS_LENGTH", "4096"),
    ])
    .create()
}

#[laravel::test(app = create_sha512)]
async fn every_algorithm_and_length_round_trips(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;
    assert_eq!(issued.plain_text.expose().len(), 4096);
    assert_eq!(issued.token.token_hash.expose().len(), 128);
    let b = rotate(&api, &issued, "acc-b").await?;
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_none());
    revoker.assert_revoked("acc-b");
    assert!(fresh(&b.token).await?.revoked_at.is_some());
    Ok(())
}
