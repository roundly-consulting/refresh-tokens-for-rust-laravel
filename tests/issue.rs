//! Issuing: hashing at rest, families, lifetimes, the absolute cap, metadata and the family
//! checks (the PHP `IssueTest`, `AbsoluteTtlTest` and `FamilyValidationTest`).

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, ToSpan};
use refresh_tokens_for_rust_laravel::{
    InvalidTokenConfiguration, InvalidTokenFamily, IssueContext, RefreshToken, RefreshTokenIssued, RefreshTokensError,
    RevocationReason, RotationContext, issue_for, refresh_tokens,
};
use serde_json::{Map, Value, json};

use common::{owner, user};

fn meta(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn family_error(result: Result<impl std::fmt::Debug, RefreshTokensError>) -> InvalidTokenFamily {
    match result {
        Err(RefreshTokensError::InvalidTokenFamily(error)) => error,
        other => panic!("expected an InvalidTokenFamily error, got {other:?}"),
    }
}

fn config_error(result: Result<impl std::fmt::Debug, RefreshTokensError>) -> InvalidTokenConfiguration {
    match result {
        Err(RefreshTokensError::InvalidTokenConfiguration(error)) => error,
        other => panic!("expected an InvalidTokenConfiguration error, got {other:?}"),
    }
}

#[laravel::test(app = common::create)]
async fn issues_a_token_storing_only_the_hash(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada").await?;
    let issued = refresh_tokens()
        .await?
        .issue(
            &owner(&ada),
            IssueContext::new()
                .ip_address("203.0.113.9")
                .user_agent("PestBrowser/1.0")
                .access_reference("acc-ref-1"),
        )
        .await?;

    assert_eq!(issued.plain_text.expose().len(), 64);
    let row = &issued.token;
    assert_eq!(
        row.token_hash.expose(),
        Digest::new(HashAlgorithm::Sha256).hex(issued.plain_text.expose())
    );
    assert_ne!(row.token_hash.expose(), issued.plain_text.expose());
    assert_eq!(row.owner_type, "user");
    assert_eq!(row.owner_id, ada.id);
    assert_eq!(
        row.access_reference
            .as_ref()
            .map(refresh_tokens_for_rust_laravel::AccessReference::expose),
        Some("acc-ref-1")
    );
    assert_eq!(row.ip_address.as_deref(), Some("203.0.113.9"));
    assert_eq!(row.user_agent.as_deref(), Some("PestBrowser/1.0"));
    assert!(row.revoked_at.is_none());
    assert!(row.is_usable());

    // Secrets never reach Debug output or serialization.
    let debug = format!("{issued:?}");
    assert!(!debug.contains(issued.plain_text.expose()), "{debug}");
    assert!(!debug.contains("acc-ref-1"), "{debug}");
    let json = serde_json::to_string(row).map_err(|error| laravel::Error::msg(error.to_string()))?;
    assert!(
        !json.contains("token_hash") && !json.contains("access_reference"),
        "{json}"
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn roots_a_new_family_or_inherits_one(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let first = api.issue(&ada, IssueContext::new()).await?;
    let inherited = api
        .issue(&ada, IssueContext::new().family_id(first.token.family_id.to_string()))
        .await?;
    let fresh = api.issue(&ada, IssueContext::new()).await?;

    assert_eq!(inherited.token.family_id, first.token.family_id);
    assert_ne!(fresh.token.family_id, first.token.family_id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn fires_refresh_token_issued(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let ada = user("Ada").await?;
    let issued = refresh_tokens().await?.issue(&owner(&ada), IssueContext::new()).await?;

    events.assert_dispatched_where::<RefreshTokenIssued>(|event| {
        event.token_id == issued.token.id
            && event.family_id == issued.token.family_id
            && event.owner_type == "user"
            && event.owner_id == ada.id
    });
    Ok(())
}

fn create_one_hour() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_TTL", "3600"), ("REFRESH_TOKENS_ABSOLUTE_TTL", "0")]).create()
}

#[laravel::test(app = create_one_hour)]
async fn honours_the_configured_and_per_issue_ttl(app: Application) -> laravel::Result<()> {
    app.freeze_second(); // Rows store microseconds; Linux clocks tick in nanoseconds.
    let now = laravel::now().timestamp();
    let ada = owner(&user("Ada").await?);
    let configured = refresh_tokens().await?.issue(&ada, IssueContext::new()).await?;
    assert_eq!(
        configured.token.expires_at.duration_since(now),
        SignedDuration::from_secs(3600)
    );

    let per_issue = refresh_tokens()
        .await?
        .issue(&ada, IssueContext::new().ttl(120))
        .await?;
    assert_eq!(
        per_issue.token.expires_at.duration_since(now),
        SignedDuration::from_secs(120)
    );
    assert!(configured.token.absolute_expires_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn issues_through_the_fluent_builder(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let root = "0190A5C4-1111-7000-8000-000000000001";
    let issued = issue_for(&ada)
        .with_ip(Some("198.51.100.7".to_owned()))
        .with_user_agent(Some("Agent/2".to_owned()))
        .linked_to(Some("jti-1"))
        .starting_family(root)
        .ttl(600)
        .absolute_ttl(0)
        .meta(meta(json!({"tenant": 7})))
        .issue()
        .await?;

    let row = &issued.token;
    assert_eq!(row.family_id.to_string(), root.to_lowercase());
    assert_eq!(row.ip_address.as_deref(), Some("198.51.100.7"));
    assert_eq!(row.user_agent.as_deref(), Some("Agent/2"));
    assert!(
        row.access_reference
            .as_ref()
            .is_some_and(|reference| reference.matches("jti-1"))
    );
    assert!(row.absolute_expires_at.is_none());
    assert_eq!(row.session_meta(), meta(json!({"tenant": 7})));

    let next = issue_for(&ada).in_family(Some(root)).issue().await?;
    assert_eq!(next.token.family_id, row.family_id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn validates_caller_chosen_family_ids(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let bob = owner(&user("Bob").await?);
    let api = refresh_tokens().await?;

    let malformed = api.issue(&ada, IssueContext::new().new_family_id("not-a-uuid")).await;
    assert_eq!(
        family_error(malformed),
        InvalidTokenFamily::Malformed("not-a-uuid".to_owned())
    );
    // Braced, URN and unhyphenated forms are refused, as PHP's `Str::isUuid` refuses them.
    for form in [
        "{0190a5c4-1111-7000-8000-000000000001}",
        "0190a5c4111170008000000000000001",
    ] {
        let refused = api.issue(&ada, IssueContext::new().new_family_id(form)).await;
        assert!(matches!(family_error(refused), InvalidTokenFamily::Malformed(_)));
    }

    let taken = api.issue(&bob, IssueContext::new()).await?;
    let again = api
        .issue(
            &ada,
            IssueContext::new().new_family_id(taken.token.family_id.to_string()),
        )
        .await;
    assert_eq!(
        family_error(again),
        InvalidTokenFamily::AlreadyExists(taken.token.family_id.to_string())
    );

    let both = api
        .issue(
            &ada,
            IssueContext::new()
                .family_id(taken.token.family_id.to_string())
                .new_family_id("x"),
        )
        .await;
    assert_eq!(family_error(both), InvalidTokenFamily::Ambiguous);
    assert_eq!(RefreshToken::query().count().await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_trashed_family_id_is_still_taken(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let mut issued = api.issue(&ada, IssueContext::new()).await?;
    issued.token.trash().await?;
    let again = api
        .issue(
            &ada,
            IssueContext::new().new_family_id(issued.token.family_id.to_string()),
        )
        .await;
    assert!(matches!(family_error(again), InvalidTokenFamily::AlreadyExists(_)));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn treats_family_ids_case_insensitively(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let root = api.issue(&ada, IssueContext::new()).await?;
    let upper = root.token.family_id.to_string().to_uppercase();

    let next = api.issue(&ada, IssueContext::new().family_id(&upper)).await?;
    assert_eq!(next.token.family_id, root.token.family_id);
    assert!(api.find_session(&ada, &upper).await?.is_some());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn refuses_out_of_range_lifetimes_and_references(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;

    let ttl = api.issue(&ada, IssueContext::new().ttl(0)).await;
    assert_eq!(config_error(ttl), InvalidTokenConfiguration::InvalidTtl(0));
    let absolute = api.issue(&ada, IssueContext::new().absolute_ttl(-1)).await;
    assert_eq!(
        config_error(absolute),
        InvalidTokenConfiguration::InvalidAbsoluteTtl(-1)
    );
    let wide = api
        .issue(&ada, IssueContext::new().access_reference("x".repeat(65)))
        .await;
    assert_eq!(
        config_error(wide),
        InvalidTokenConfiguration::AccessReferenceTooLong {
            length: 65,
            maximum: 64
        }
    );
    // Bytes, not characters: 22 three-byte characters are 66 bytes.
    let multibyte = api
        .issue(&ada, IssueContext::new().access_reference("€".repeat(22)))
        .await;
    assert!(matches!(
        config_error(multibyte),
        InvalidTokenConfiguration::AccessReferenceTooLong { length: 66, .. }
    ));
    assert!(
        api.issue(&ada, IssueContext::new().access_reference("x".repeat(64)))
            .await
            .is_ok()
    );
    assert_eq!(RefreshToken::query().count().await?, 1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn refuses_owners_the_table_cannot_hold(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let guest = laravel::model::create!(common::Guest { name: "G" }).await?;
    let unregistered = api.issue(&owner(&guest), IssueContext::new()).await;
    assert!(matches!(unregistered, Err(RefreshTokensError::UnregisteredOwner(ref kind)) if kind == "guest"));

    let keyed = package_toolkit_for_rust_laravel::reference::ModelRef::new("user", "abc");
    let string_key = api.issue(&keyed, IssueContext::new()).await;
    assert!(matches!(string_key, Err(RefreshTokensError::UnsupportedOwnerKey(_))));
    assert!(matches!(
        api.list_sessions(&keyed).await,
        Err(RefreshTokensError::UnsupportedOwnerKey(_))
    ));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn family_validation_refuses_what_cannot_be_extended(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let bob = owner(&user("Bob").await?);
    let api = refresh_tokens().await?;

    // Unknown, malformed (never a raw database error), another owner's.
    let missing = "0190a5c4-1111-7000-8000-000000000009";
    let unknown = api.issue(&ada, IssueContext::new().family_id(missing)).await;
    assert_eq!(
        family_error(unknown),
        InvalidTokenFamily::UnknownForOwner(missing.to_owned())
    );
    let malformed = api.issue(&ada, IssueContext::new().family_id("NOT-A-UUID")).await;
    assert_eq!(
        family_error(malformed),
        InvalidTokenFamily::UnknownForOwner("not-a-uuid".to_owned())
    );
    let bobs = api.issue(&bob, IssueContext::new()).await?;
    let grafted = api
        .issue(&ada, IssueContext::new().family_id(bobs.token.family_id.to_string()))
        .await;
    assert!(matches!(family_error(grafted), InvalidTokenFamily::UnknownForOwner(_)));

    // Ended by a logout.
    let ended = api.issue(&ada, IssueContext::new()).await?;
    api.revoke(ended.plain_text.expose(), RevocationReason::Logout).await?;
    let after_logout = api
        .issue(&ada, IssueContext::new().family_id(ended.token.family_id.to_string()))
        .await;
    assert!(matches!(family_error(after_logout), InvalidTokenFamily::Ended(_)));

    // Killed by reuse detection.
    let stolen = api.issue(&ada, IssueContext::new()).await?;
    api.rotate(stolen.plain_text.expose(), RotationContext::new()).await?;
    assert!(api.redeem(stolen.plain_text.expose(), None).await?.is_none());
    let after_reuse = api
        .issue(&ada, IssueContext::new().family_id(stolen.token.family_id.to_string()))
        .await;
    assert!(matches!(family_error(after_reuse), InvalidTokenFamily::ReuseRevoked(_)));

    // An uncapped family whose newest token expired unused.
    let idle = api.issue(&ada, IssueContext::new().ttl(60).absolute_ttl(0)).await?;
    let mut row = idle.token.clone();
    let past = laravel::now().timestamp() - SignedDuration::from_secs(1);
    update!(row { expires_at: past }).await?;
    let expired = api
        .issue(&ada, IssueContext::new().family_id(idle.token.family_id.to_string()))
        .await;
    assert!(matches!(family_error(expired), InvalidTokenFamily::Expired(_)));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn refuses_a_family_past_its_absolute_lifetime(app: Application) -> laravel::Result<()> {
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let root = api.issue(&ada, IssueContext::new().absolute_ttl(3600)).await?;
    app.travel(2.hours());
    let late = api
        .issue(&ada, IssueContext::new().family_id(root.token.family_id.to_string()))
        .await;
    assert!(matches!(family_error(late), InvalidTokenFamily::Expired(_)));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn inherits_from_a_just_redeemed_row_whose_expiry_passed(app: Application) -> laravel::Result<()> {
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let root = api.issue(&ada, IssueContext::new().ttl(60)).await?;
    let redeemed = api.redeem(root.plain_text.expose(), None).await?;
    assert!(redeemed.is_some());
    // The redeemed row is revoked (rotated), so its own expiry no longer decides.
    app.travel(2.minutes());
    let next = api
        .issue(&ada, IssueContext::new().family_id(root.token.family_id.to_string()))
        .await?;
    assert_eq!(next.token.family_id, root.token.family_id);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_absolute_cap_clamps_and_carries(app: Application) -> laravel::Result<()> {
    app.freeze_second(); // Rows store microseconds; Linux clocks tick in nanoseconds.
    let now = laravel::now().timestamp();
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;

    // The root stores its start and its end, and is clamped itself.
    let root = api
        .issue(&ada, IssueContext::new().ttl(7200).absolute_ttl(3600))
        .await?;
    assert_eq!(root.token.family_started_at, Some(now));
    let end = now + SignedDuration::from_secs(3600);
    assert_eq!(root.token.absolute_expires_at, Some(end));
    assert_eq!(root.token.expires_at, end);

    // A rotation keeps the stored cap, whatever the per-issue or configured one says.
    app.travel(10.minutes());
    let rotated = api
        .rotate(root.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    let replacement = &rotated.new_refresh_token.token;
    assert_eq!(replacement.family_started_at, Some(now));
    assert_eq!(replacement.absolute_expires_at, Some(end));
    assert_eq!(replacement.expires_at, end);

    // A per-issue absolute ttl is ignored when inheriting.
    let inherited = api
        .issue(
            &ada,
            IssueContext::new()
                .family_id(root.token.family_id.to_string())
                .absolute_ttl(99_999),
        )
        .await?;
    assert_eq!(inherited.token.absolute_expires_at, Some(end));

    // A per-issue absolute ttl of 0 is uncapped.
    let uncapped = api.issue(&ada, IssueContext::new().absolute_ttl(0)).await?;
    assert!(uncapped.token.absolute_expires_at.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_cap_survives_the_root_being_pruned(app: Application) -> laravel::Result<()> {
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let root = api.issue(&ada, IssueContext::new().absolute_ttl(90 * 86_400)).await?;
    let rotated = api
        .rotate(root.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    app.travel(40.days());
    // The root (revoked 40 days ago) is pruned; the replacement still carries the cap.
    let fresh = api
        .rotate(rotated.new_refresh_token.plain_text.expose(), RotationContext::new())
        .await;
    assert!(fresh.is_ok());
    assert!(api.prune(None).await? >= 1);
    let remaining = RefreshToken::query()
        .filter(RefreshToken::for_family(root.token.family_id))
        .latest(RefreshToken::id)
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("no row"))?;
    assert_eq!(remaining.absolute_expires_at, root.token.absolute_expires_at);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn merges_session_meta_across_rotation(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = owner(&user("Ada").await?);
    let api = refresh_tokens().await?;
    let root = api
        .issue(&ada, IssueContext::new().meta(meta(json!({"tenant": 7, "app": "web"}))))
        .await?;
    let merged = api
        .rotate(
            root.plain_text.expose(),
            RotationContext::new().meta(meta(json!({"app": "ios", "push": true}))),
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    assert_eq!(
        merged.new_refresh_token.token.session_meta(),
        meta(json!({"tenant": 7, "app": "ios", "push": true}))
    );
    let unchanged = api
        .rotate(merged.new_refresh_token.plain_text.expose(), RotationContext::new())
        .await?
        .ok_or_else(|| laravel::Error::msg("rotation failed"))?;
    assert_eq!(
        unchanged.new_refresh_token.token.session_meta(),
        meta(json!({"tenant": 7, "app": "ios", "push": true}))
    );

    // Nothing given and nothing inherited stores no metadata at all.
    let bare = api.issue(&ada, IssueContext::new().meta(Map::new())).await?;
    assert!(bare.token.meta.is_none());
    Ok(())
}
