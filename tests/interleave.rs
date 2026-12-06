//! Races pinned deterministically: a hook runs the "concurrent" operation right after a token
//! row is inserted, between an issue's insert and its post-insert recheck (the PHP
//! `ReuseRaceTest` and `LogoutRaceTest` cases that inject work around the insert).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};

use laravel::event::Event;
use laravel::model::{Created, update};
use laravel::str::Uuid;
use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    InvalidTokenFamily, IssueContext, RefreshToken, RefreshTokensError, RevocationReason, RotationContext,
    refresh_tokens,
};

use common::{owner, user};

type Hook = Box<dyn FnOnce(RefreshToken) -> Pin<Box<dyn Future<Output = laravel::Result<()>> + Send>> + Send>;

/// One hook per family id: family ids are random, so tests running in parallel never meet.
static HOOKS: LazyLock<Mutex<HashMap<Uuid, Hook>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn on_insert_into(family_id: Uuid, hook: Hook) {
    if let Ok(mut hooks) = HOOKS.lock() {
        hooks.insert(family_id, hook);
    }
}

fn create() -> Application {
    common::configure()
        .with_events(|events, _| {
            events.listen_at_dispatch(async |event: Event<Created<RefreshToken>>| -> laravel::Result<()> {
                let hook = HOOKS
                    .lock()
                    .ok()
                    .and_then(|mut hooks| hooks.remove(&event.model.family_id));
                match hook {
                    Some(hook) => hook(event.model.clone()).await,
                    None => Ok(()),
                }
            });
        })
        .create()
}

async fn fresh(id: i64) -> laravel::Result<RefreshToken> {
    RefreshToken::query()
        .filter(RefreshToken::id.eq(id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("the row is gone"))
}

#[laravel::test(app = create)]
async fn a_replacement_born_into_a_family_reuse_killed_is_revoked(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = api.issue(&owner(&ada), IssueContext::new()).await?;
    let b = api
        .rotate(a.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;

    // While B's replacement C is being inserted, the thief replays A: reuse.
    let replay = a.plain_text.expose().to_owned();
    on_insert_into(
        a.token.family_id,
        Box::new(move |_| {
            Box::pin(async move {
                refresh_tokens().await?.redeem(&replay, None).await?;
                Ok(())
            })
        }),
    );
    let rotated = api
        .rotate(b.new_refresh_token.plain_text.expose(), RotationContext::new())
        .await?;
    assert!(rotated.is_none());
    let live = RefreshToken::query()
        .filter(RefreshToken::for_family(a.token.family_id))
        .filter(RefreshToken::active())
        .count()
        .await?;
    assert_eq!(live, 0);
    Ok(())
}

#[laravel::test(app = create)]
async fn a_replacement_whose_session_was_logged_out_around_its_insert_is_revoked(
    app: Application,
) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let me = owner(&ada);
    let a = api.issue(&me, IssueContext::new()).await?;

    let family = a.token.family_id.to_string();
    let who = me.clone();
    on_insert_into(
        a.token.family_id,
        Box::new(move |_| {
            Box::pin(async move {
                refresh_tokens()
                    .await?
                    .revoke_session_by_family(&who, &family, RevocationReason::Logout)
                    .await?;
                Ok(())
            })
        }),
    );
    let rotated = api.rotate(a.plain_text.expose(), RotationContext::new()).await?;
    assert!(rotated.is_none());
    let newest = RefreshToken::query()
        .filter(RefreshToken::for_family(a.token.family_id))
        .latest(RefreshToken::id)
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("no row"))?;
    assert_eq!(newest.revoked_reason, Some(RevocationReason::Logout));
    Ok(())
}

#[laravel::test(app = create)]
async fn a_replacement_whose_family_was_sealed_before_its_insert_revokes_itself(
    app: Application,
) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let a = api.issue(&owner(&ada), IssueContext::new()).await?;

    // A seal relabelled the claimed row between the issue's checks and its insert.
    let source = a.token.id;
    on_insert_into(
        a.token.family_id,
        Box::new(move |_| {
            Box::pin(async move {
                let mut claimed = fresh(source).await?;
                update!(claimed {
                    revoked_reason: Some(RevocationReason::LogoutAll)
                })
                .await?;
                Ok(())
            })
        }),
    );
    let redeemed = api
        .redeem(a.plain_text.expose(), None)
        .await?
        .ok_or_else(|| laravel::Error::msg("not redeemed"))?;
    let issued = api
        .issue(
            &owner(&ada),
            IssueContext::new().family_id(redeemed.family_id.to_string()),
        )
        .await?;
    assert_eq!(issued.token.revoked_reason, Some(RevocationReason::LogoutAll));
    assert_eq!(
        fresh(issued.token.id).await?.revoked_reason,
        Some(RevocationReason::LogoutAll)
    );
    Ok(())
}

#[laravel::test(app = create)]
async fn a_root_another_owner_took_between_check_and_insert_is_withdrawn(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let bob = owner(&user("Bob").await?);
    let chosen = laravel::str::uuid();

    on_insert_into(
        chosen,
        Box::new(move |_| {
            Box::pin(async move {
                RefreshToken::factory()
                    .for_owner(&bob)
                    .for_family(chosen)
                    .create()
                    .await?;
                Ok(())
            })
        }),
    );
    let refused = api
        .issue(&owner(&ada), IssueContext::new().new_family_id(chosen.to_string()))
        .await;
    assert!(matches!(
        refused,
        Err(RefreshTokensError::InvalidTokenFamily(
            InvalidTokenFamily::AlreadyExists(_)
        ))
    ));
    let owners: Vec<i64> = RefreshToken::query()
        .filter(RefreshToken::for_family(chosen))
        .get()
        .await?
        .iter()
        .map(|row| row.owner_id)
        .collect();
    assert_eq!(owners.len(), 1);
    assert!(!owners.contains(&ada.id));
    Ok(())
}

#[laravel::test(app = create)]
async fn a_rescan_catches_a_member_inserted_during_the_kill(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = user("Ada").await?;
    let me = owner(&ada);
    let a = api.issue(&me, IssueContext::new()).await?;
    let b = api
        .rotate(a.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;

    // A sibling lands in the family while the theft response runs: it must not survive.
    let family = a.token.family_id;
    let who = me.clone();
    let replay = a.plain_text.expose().to_owned();
    on_insert_into(
        family,
        Box::new(move |_| {
            Box::pin(async move {
                refresh_tokens().await?.redeem(&replay, None).await?;
                Ok(())
            })
        }),
    );
    let sibling = RefreshToken::factory()
        .for_owner(&who)
        .for_family(family)
        .create()
        .await?;
    assert!(fresh(sibling.id).await?.revoked_at.is_some());
    assert_eq!(
        fresh(b.new_refresh_token.token.id).await?.revoked_reason,
        Some(RevocationReason::ReuseDetected)
    );
    Ok(())
}
