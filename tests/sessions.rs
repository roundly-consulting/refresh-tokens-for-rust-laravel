//! Sessions: listing, finding, every revoke verb, logout with a spent token, sealing sessions
//! caught mid-rotation, and enriching (the PHP `SessionsTest`, `LogoutWithSpentTokenTest`,
//! `LogoutRaceTest` and `EnrichTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use refresh_tokens_for_rust_laravel::{
    AccessTokenRevoker, DeviceData, DeviceType, FakeAccessTokenRevoker, HasRefreshTokens, IssueContext, LocationData,
    NewRefreshToken, RefreshToken, RefreshTokenReuseDetected, RefreshTokensApi, RefreshTokensError, RevocationReason,
    RotationContext, SessionRevoked, refresh_tokens, session, sessions,
};

use common::{User, client, owner, user};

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
async fn lists_only_active_sessions_newest_first(app: Application) -> laravel::Result<()> {
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let first = issue(&api, &ada, "acc-1").await?;
    app.travel(1.minute());
    let second = issue(&api, &ada, "acc-2").await?;
    let revoked = issue(&api, &ada, "acc-3").await?;
    api.revoke(revoked.plain_text.expose(), RevocationReason::Logout)
        .await?;
    let mut trashed = issue(&api, &ada, "acc-4").await?;
    trashed.token.trash().await?;
    issue(&api, &user("Bob").await?, "acc-bob").await?;

    let listed: Vec<i64> = sessions(&owner(&ada)).all().await?.iter().map(|row| row.id).collect();
    assert_eq!(listed, vec![second.token.id, first.token.id]);
    assert_eq!(ada.active_sessions().count().await?, 2);
    assert_eq!(ada.refresh_tokens().count().await?, 3);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revokes_one_session_and_is_idempotent(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = issue(&api, &ada, "acc-a").await?;

    assert!(session(issued.token.id).revoke(RevocationReason::Manual).await?);
    assert!(!session(&issued.token).revoke(RevocationReason::Manual).await?);
    revoker.assert_revoked_count(1);
    revoker.assert_revoked("acc-a");
    let row = fresh(&issued.token).await?;
    assert_eq!(row.revoked_reason, Some(RevocationReason::Manual));
    events.assert_dispatched_where::<SessionRevoked>(|event| {
        event.token_id == issued.token.id
            && event.reason == RevocationReason::Manual
            && event
                .access_reference
                .as_ref()
                .is_some_and(|reference| reference.matches("acc-a"))
    });
    // The event's Debug output never shows the reference.
    let shown = format!("{:?}", events.dispatched::<SessionRevoked>());
    assert!(!shown.contains("acc-a"), "{shown}");

    let missing = session(i64::MAX).revoke(RevocationReason::Manual).await;
    assert!(matches!(missing, Err(RefreshTokensError::SessionNotFound(id)) if id == i64::MAX));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoke_others_keeps_the_current_session(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let current = issue(&api, &ada, "acc-current").await?;
    let phone = issue(&api, &ada, "acc-phone").await?;
    let laptop = issue(&api, &ada, "acc-laptop").await?;

    assert_eq!(ada.revoke_other_sessions(Some("acc-current")).await?, 2);
    assert!(fresh(&current.token).await?.is_usable());
    assert_eq!(
        fresh(&phone.token).await?.revoked_reason,
        Some(RevocationReason::LogoutAll)
    );
    assert!(fresh(&laptop.token).await?.revoked_at.is_some());
    revoker.assert_not_revoked("acc-current");

    assert_eq!(ada.revoke_all_sessions(RevocationReason::LogoutAll).await?, 1);
    assert_eq!(ada.revoke_all_sessions(RevocationReason::LogoutAll).await?, 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn logs_out_by_plaintext(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let target = issue(&api, &ada, "acc-a").await?;
    let other = issue(&api, &ada, "acc-b").await?;

    assert!(api.revoke(target.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(
        fresh(&target.token).await?.revoked_reason,
        Some(RevocationReason::Logout)
    );
    assert!(fresh(&other.token).await?.is_usable());
    assert!(!api.revoke("unknown", RevocationReason::Logout).await?);
    assert!(!api.revoke(target.plain_text.expose(), RevocationReason::Logout).await?);

    // An expired, unused token: nothing to end, no side effects.
    let idle = api
        .issue(&owner(&ada), IssueContext::new().ttl(60).access_reference("acc-idle"))
        .await?;
    app.travel(2.minutes());
    assert!(!api.revoke(idle.plain_text.expose(), RevocationReason::Logout).await?);
    assert!(fresh(&idle.token).await?.revoked_at.is_none());
    revoker.assert_not_revoked("acc-idle");

    // Every verb persists the reason it was given.
    let security = issue(&api, &ada, "acc-s").await?;
    assert!(
        api.revoke(security.plain_text.expose(), RevocationReason::Security)
            .await?
    );
    assert_eq!(
        fresh(&security.token).await?.revoked_reason,
        Some(RevocationReason::Security)
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn finds_and_revokes_by_family_owner_scoped(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let bob = user("Bob").await?;
    let acme = client("Acme").await?;
    let root = issue(&api, &ada, "acc-1").await?;
    let sibling = api
        .issue(
            &owner(&ada),
            IssueContext::new()
                .family_id(root.token.family_id.to_string())
                .access_reference("acc-2"),
        )
        .await?;
    let family = root.token.family_id.to_string();

    let found = ada
        .find_session(&family)
        .await?
        .ok_or_else(|| laravel::Error::msg("not found"))?;
    assert_eq!(found.id, sibling.token.id);
    assert!(bob.find_session(&family).await?.is_none());
    assert!(sessions(&owner(&acme)).find(&family).await?.is_none());
    assert!(
        !sessions(&owner(&acme))
            .revoke(&family, RevocationReason::Logout)
            .await?
    );

    // A malformed id answers None / false before any query.
    assert!(ada.find_session("nope").await?.is_none());
    assert!(!ada.revoke_session("nope", RevocationReason::Logout).await?);

    assert!(ada.revoke_session(&family, RevocationReason::Logout).await?);
    revoker.assert_revoked("acc-1");
    revoker.assert_revoked("acc-2");
    revoker.assert_revoked_count(2);
    assert_eq!(fresh(&root.token).await?.revoked_reason, Some(RevocationReason::Logout));
    assert!(!ada.revoke_session(&family, RevocationReason::Logout).await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn revokes_all_but_a_kept_family(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let kept = issue(&api, &ada, "acc-kept").await?;
    let other = issue(&api, &ada, "acc-other").await?;
    let third = issue(&api, &ada, "acc-third").await?;

    let upper = kept.token.family_id.to_string().to_uppercase();
    let revoked = sessions(&owner(&ada))
        .revoke_all_except(Some(&upper), RevocationReason::CredentialsChanged)
        .await?;
    assert_eq!(revoked, 2);
    assert!(fresh(&kept.token).await?.is_usable());
    assert_eq!(
        fresh(&other.token).await?.revoked_reason,
        Some(RevocationReason::CredentialsChanged)
    );
    assert!(fresh(&third.token).await?.revoked_at.is_some());

    // None, or an unrecognisable id, revokes everything.
    let unrecognised = sessions(&owner(&ada))
        .revoke_all_except(Some("garbage"), RevocationReason::LogoutAll)
        .await?;
    assert_eq!(unrecognised, 1);
    assert_eq!(
        sessions(&owner(&ada))
            .revoke_all_except(None, RevocationReason::LogoutAll)
            .await?,
        0
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_spent_token_at_logout_is_reuse(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    let b = rotate(&api, &a, "acc-b").await?;
    let c = rotate(&api, &b, "acc-c").await?;

    assert!(api.revoke(a.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(
        fresh(&c.token).await?.revoked_reason,
        Some(RevocationReason::ReuseDetected)
    );
    revoker.assert_revoked("acc-c");
    events.assert_dispatched_times::<RefreshTokenReuseDetected>(1);

    // Its session already ended: false, and no second signal.
    assert!(!api.revoke(a.plain_text.expose(), RevocationReason::Logout).await?);
    events.assert_dispatched_times::<RefreshTokenReuseDetected>(1);

    // Another owner is untouched.
    let bob = user("Bob").await?;
    let bobs = issue(&api, &bob, "acc-bob").await?;
    let d = issue(&api, &ada, "acc-d").await?;
    rotate(&api, &d, "acc-e").await?;
    api.revoke(d.plain_text.expose(), RevocationReason::Logout).await?;
    assert!(fresh(&bobs.token).await?.is_usable());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_spent_token_ends_a_session_caught_mid_rotation(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    let in_flight = api
        .redeem(a.plain_text.expose(), None)
        .await?
        .ok_or_else(|| laravel::Error::msg("not redeemed"))?;

    assert!(api.revoke(a.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(
        fresh(&a.token).await?.revoked_reason,
        Some(RevocationReason::ReuseDetected)
    );
    // The in-flight replacement is refused: the logout can't be outrun by the refresh.
    let late = api
        .issue(
            &owner(&ada),
            IssueContext::new().family_id(in_flight.family_id.to_string()),
        )
        .await;
    assert!(matches!(late, Err(RefreshTokensError::InvalidTokenFamily(_))));
    revoker.assert_revoked("acc-a");
    events.assert_dispatched_where::<SessionRevoked>(|event| {
        event.family_id == a.token.family_id && event.reason == RevocationReason::ReuseDetected
    });
    Ok(())
}

// The tokens are named for their place in the lineage, as the PHP tests name them.
#[allow(clippy::many_single_char_names)]
#[laravel::test(app = common::create_grace)]
async fn inside_the_grace_a_spent_token_logs_the_lineage_out(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = issue(&api, &ada, "acc-a").await?;
    let b = rotate(&api, &a, "acc-b").await?;

    assert!(api.revoke(a.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(fresh(&b.token).await?.revoked_reason, Some(RevocationReason::Logout));
    // The spent row keeps its own story.
    assert_eq!(fresh(&a.token).await?.revoked_reason, Some(RevocationReason::Rotated));
    revoker.assert_revoked("acc-b");
    events.assert_not_dispatched::<RefreshTokenReuseDetected>();
    events.assert_dispatched_where::<SessionRevoked>(|event| {
        event.reason == RevocationReason::Logout
            && event
                .access_reference
                .as_ref()
                .is_some_and(|reference| reference.matches("acc-b"))
    });

    // Mid-rotation inside the grace: sealed with the caller's reason.
    let c = issue(&api, &ada, "acc-c").await?;
    api.redeem(c.plain_text.expose(), None).await?;
    assert!(api.revoke(c.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(fresh(&c.token).await?.revoked_reason, Some(RevocationReason::Logout));
    revoker.assert_revoked("acc-c");

    // Past the grace, a spent token at logout is reuse again.
    let d = issue(&api, &ada, "acc-d").await?;
    let e = rotate(&api, &d, "acc-e").await?;
    app.travel(2.minutes());
    assert!(api.revoke(d.plain_text.expose(), RevocationReason::Logout).await?);
    assert_eq!(
        fresh(&e.token).await?.revoked_reason,
        Some(RevocationReason::ReuseDetected)
    );
    events.assert_dispatched_times::<RefreshTokenReuseDetected>(1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_logout_seals_sessions_caught_mid_rotation(app: Application) -> laravel::Result<()> {
    let revoker = revoker(&app);
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;

    // A global logout.
    let a = issue(&api, &ada, "acc-a").await?;
    let in_flight = api.redeem(a.plain_text.expose(), None).await?;
    assert_eq!(
        api.revoke_all_sessions(&owner(&ada), RevocationReason::LogoutAll)
            .await?,
        1
    );
    revoker.assert_revoked("acc-a");
    let family = in_flight.map_or_default(|result| result.family_id.to_string());
    assert!(
        api.issue(&owner(&ada), IssueContext::new().family_id(&family))
            .await
            .is_err()
    );
    // Sealed exactly once: a second revoke finds nothing left.
    assert_eq!(
        api.revoke_all_sessions(&owner(&ada), RevocationReason::LogoutAll)
            .await?,
        0
    );

    // By family id.
    let b = issue(&api, &ada, "acc-b").await?;
    api.redeem(b.plain_text.expose(), None).await?;
    assert!(
        api.revoke_session_by_family(&owner(&ada), &b.token.family_id.to_string(), RevocationReason::Logout)
            .await?
    );
    assert_eq!(fresh(&b.token).await?.revoked_reason, Some(RevocationReason::Logout));

    // All-except keeps the kept one mid-rotation.
    let kept = issue(&api, &ada, "acc-kept").await?;
    let other = issue(&api, &ada, "acc-other").await?;
    api.redeem(kept.plain_text.expose(), None).await?;
    api.redeem(other.plain_text.expose(), None).await?;
    let kept_family = kept.token.family_id.to_string();
    assert_eq!(
        sessions(&owner(&ada))
            .revoke_all_except(Some(&kept_family), RevocationReason::LogoutAll)
            .await?,
        1
    );
    let resumed = api
        .issue(&owner(&ada), IssueContext::new().family_id(&kept_family))
        .await?;
    assert!(resumed.token.revoked_at.is_none());

    // Others-by-reference keeps the current session mid-rotation.
    let current = issue(&api, &ada, "acc-current").await?;
    let elsewhere = issue(&api, &ada, "acc-elsewhere").await?;
    api.redeem(current.plain_text.expose(), None).await?;
    api.redeem(elsewhere.plain_text.expose(), None).await?;
    assert_eq!(
        api.revoke_other_sessions(&owner(&ada), Some("acc-current"), RevocationReason::LogoutAll)
            .await?,
        2
    );
    assert_eq!(
        fresh(&current.token).await?.revoked_reason,
        Some(RevocationReason::Rotated)
    );
    assert_eq!(
        fresh(&elsewhere.token).await?.revoked_reason,
        Some(RevocationReason::LogoutAll)
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_seal_never_touches_another_owner_or_a_completed_rotation(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let bob = user("Bob").await?;
    let bobs = issue(&api, &bob, "acc-bob").await?;
    api.redeem(bobs.plain_text.expose(), None).await?;
    let done = issue(&api, &ada, "acc-done").await?;
    let replacement = rotate(&api, &done, "acc-next").await?;

    api.revoke_all_sessions(&owner(&ada), RevocationReason::LogoutAll)
        .await?;
    assert_eq!(
        fresh(&bobs.token).await?.revoked_reason,
        Some(RevocationReason::Rotated)
    );
    // The completed rotation's spent row keeps `rotated`; its replacement is revoked.
    assert_eq!(
        fresh(&done.token).await?.revoked_reason,
        Some(RevocationReason::Rotated)
    );
    assert_eq!(
        fresh(&replacement.token).await?.revoked_reason,
        Some(RevocationReason::LogoutAll)
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn enriches_device_and_location(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let issued = api
        .issue(
            &owner(&ada),
            IssueContext::new().ip_address("10.0.0.1").access_reference("acc-a"),
        )
        .await?;

    session(issued.token.id)
        .enrich(
            DeviceData::new()
                .browser("Firefox")
                .browser_version("128")
                .os("macOS")
                .os_version("15")
                .device_type(DeviceType::Desktop)
                .bot(false),
            Some(
                LocationData::new()
                    .country("Slovakia")
                    .city("Bratislava")
                    .country_code("SK")
                    .ip_address("203.0.113.5"),
            ),
        )
        .await?;
    let row = fresh(&issued.token).await?;
    assert_eq!(row.browser.as_deref(), Some("Firefox"));
    assert_eq!(row.browser_version.as_deref(), Some("128"));
    assert_eq!(row.os.as_deref(), Some("macOS"));
    assert_eq!(row.os_version.as_deref(), Some("15"));
    assert_eq!(row.device_kind(), Some(DeviceType::Desktop));
    assert_eq!(row.is_bot, Some(false));
    assert_eq!(row.city.as_deref(), Some("Bratislava"));
    assert_eq!(row.ip_address.as_deref(), Some("203.0.113.5"));
    // Auth columns untouched.
    assert_eq!(row.token_hash, issued.token.token_hash);
    assert!(row.is_usable());

    // Device-only keeps the stored location; the device columns are overwritten, None included.
    session(&row).enrich(DeviceData::new().browser("Safari"), None).await?;
    let row = fresh(&issued.token).await?;
    assert_eq!(row.browser.as_deref(), Some("Safari"));
    assert!(row.os.is_none());
    assert_eq!(row.city.as_deref(), Some("Bratislava"));

    // Unknown ids and enum-cast violations are refused.
    let missing = session(i64::MAX).enrich(DeviceData::new(), None).await;
    assert!(matches!(missing, Err(RefreshTokensError::SessionNotFound(_))));
    let invalid = session(issued.token.id)
        .enrich(DeviceData::new().device_type("smart-fridge"), None)
        .await;
    assert!(matches!(invalid, Err(RefreshTokensError::InvalidDeviceType(ref value)) if value == "smart-fridge"));
    Ok(())
}

fn create_string_cast() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_DEVICE_TYPE_CAST", "string")]).create()
}

#[laravel::test(app = create_string_cast)]
async fn the_string_cast_stores_any_device_type(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let issued = issue(&api, &user("Ada").await?, "acc-a").await?;
    session(issued.token.id)
        .enrich(DeviceData::new().device_type("smart-fridge"), None)
        .await?;
    let row = fresh(&issued.token).await?;
    assert_eq!(row.device_type.as_deref(), Some("smart-fridge"));
    assert!(row.device_kind().is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn trashed_rows_are_invisible_to_the_package(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let mut issued = issue(&api, &ada, "acc-a").await?;
    issued.token.trash().await?;
    assert!(issued.token.trashed());
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_none());
    assert!(matches!(
        session(issued.token.id).revoke(RevocationReason::Manual).await,
        Err(RefreshTokensError::SessionNotFound(_))
    ));
    assert_eq!(
        RefreshToken::query()
            .filter(RefreshToken::only_trashed())
            .count()
            .await?,
        1
    );

    issued.token.restore().await?;
    let mut restored = fresh(&issued.token).await?;
    assert!(!restored.trashed());
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_some());
    update!(restored {
        browser: Some("x".to_owned())
    })
    .await?;
    Ok(())
}
