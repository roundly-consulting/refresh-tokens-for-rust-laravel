//! Owners keyed by UUID or ULID (`REFRESH_TOKENS_KEY_TYPE=uuid|ulid`), built with the
//! `uuid-keys` / `ulid-keys` feature: `cargo test --features sqlite,uuid-keys --test string_keys`.
//! The PHP twin's string-keyed `refresh-tokens.key_type` (`morphKey('owner', …)`).

#![cfg(any(feature = "uuid-keys", feature = "ulid-keys"))]

use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::model::{create, model, update};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use refresh_tokens_for_rust_laravel::{
    HasRefreshTokens, HostKey, IssueContext, ModelRef, RefreshToken, RefreshTokenIssued, RefreshTokenRedeemed,
    RefreshTokensError, RefreshTokensServiceProvider, RevocationReason, RotationContext, SoftDeletable, host_key_type,
    refresh_tokens,
};

laravel::db::migrations!(fn string_migrations = "tests/string_migrations");

/// An owner keyed by UUID or ULID, with soft deletes.
#[model(table = "members", morph = "member")]
pub struct Member {
    /// The key.
    pub id: HostKey,
    /// The name.
    #[default]
    pub name: String,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
    /// When it was trashed.
    pub deleted_at: Option<Timestamp>,
}

impl HasRefreshTokens for Member {}

impl SoftDeletable for Member {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

fn new_key() -> HostKey {
    #[cfg(feature = "uuid-keys")]
    {
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        laravel::str::ulid()
    }
}

fn configure(key_type: &str) -> ApplicationBuilder {
    let connection = std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned());
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    testing_for_rust_laravel::app::configure(
        env!("CARGO_MANIFEST_DIR"),
        RefreshTokensServiceProvider::new().owner::<Member>(),
    )
    .with_envs([
        ("DB_CONNECTION".to_owned(), connection),
        ("DATABASE_URL".to_owned(), url),
        ("REFRESH_TOKENS_KEY_TYPE".to_owned(), key_type.to_owned()),
    ])
    .with_migrations(string_migrations())
    .refresh_database()
}

fn keyed() -> Application {
    configure(host_key_type()).create()
}

async fn member(name: &str) -> laravel::Result<Member> {
    create!(Member {
        id: new_key(),
        name: name
    })
    .await
}

#[laravel::test(app = keyed)]
async fn string_keyed_owners_issue_redeem_rotate_and_revoke(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let events = event::fake();
    let api = refresh_tokens().await?;
    let ada = member("ada").await?;
    let owner = ada.refresh_token_owner();
    assert_eq!(owner, ModelRef::of(&ada));
    assert_eq!(owner.id.to_string(), ada.id.to_string());

    let issued = ada
        .issue_refresh_token(IssueContext::new().access_reference("acc-a"))
        .await?;
    assert_eq!(issued.token.owner_id, ada.id);
    assert_eq!(issued.token.owner(), owner);
    events.assert_dispatched_where::<RefreshTokenIssued>(|event| event.owner_id == ada.id);

    let redeemed = api
        .redeem(issued.plain_text.expose(), Some("member"))
        .await?
        .unwrap_or_else(|| panic!("redeemed"));
    assert_eq!(redeemed.owner, owner);
    let found: Option<Member> = redeemed.owner_model::<Member>().await?;
    assert_eq!(found.map(|member| member.id), Some(ada.id));
    events.assert_dispatched_where::<RefreshTokenRedeemed>(|event| event.owner_id == ada.id);

    let second = ada.issue_refresh_token(IssueContext::new()).await?;
    let rotated = api
        .rotate(second.plain_text.expose(), RotationContext::new())
        .await?
        .unwrap_or_else(|| panic!("rotated"));
    assert_eq!(rotated.new_refresh_token.token.owner_id, ada.id);

    assert_eq!(ada.active_sessions().get().await?.len(), 1);
    assert_eq!(api.list_sessions(&owner).await?.len(), 1);
    let family = rotated.new_refresh_token.token.family_id.to_string();
    assert!(ada.find_session(&family).await?.is_some());
    assert!(ada.revoke_session(&family, RevocationReason::Logout).await?);
    assert!(api.list_sessions(&owner).await?.is_empty());

    // Another owner's sessions are untouched.
    let mia = member("mia").await?;
    mia.issue_refresh_token(IssueContext::new()).await?;
    ada.revoke_all_sessions(RevocationReason::LogoutAll).await?;
    assert_eq!(mia.active_sessions().get().await?.len(), 1);
    Ok(())
}

#[laravel::test(app = keyed)]
async fn a_trashed_string_keyed_owner_cannot_redeem(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let mut ada = member("ada").await?;
    let issued = ada.issue_refresh_token(IssueContext::new()).await?;
    let now = laravel::now().timestamp();
    update!(ada { deleted_at: Some(now) }).await?;
    assert!(api.redeem(issued.plain_text.expose(), None).await?.is_none());
    Ok(())
}

#[laravel::test(app = keyed)]
async fn keys_this_build_does_not_store_are_refused(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let api = refresh_tokens().await?;
    let ada = member("ada").await?;
    let canonical = ada.id.to_string();

    let mut others = vec![
        ModelRef::new("member", 5_i64),
        ModelRef::new("member", "5"),
        ModelRef::new("member", format!(" {canonical}")),
        ModelRef::new("member", format!("{{{canonical}}}")),
    ];
    if host_key_type() == "uuid" {
        others.push(ModelRef::new("member", canonical.to_uppercase()));
        others.push(ModelRef::new("member", canonical.replace('-', "")));
    } else {
        // Mixed case: lower case but for the first letter.
        let mut mixed = canonical.to_lowercase();
        if let Some(at) = mixed.find(|c: char| c.is_ascii_alphabetic()) {
            mixed.replace_range(at..=at, &mixed[at..=at].to_uppercase());
        }
        others.push(ModelRef::new("member", mixed));
    }
    for other in others {
        let error = api.issue(&other, IssueContext::new()).await.err();
        assert!(
            matches!(error, Some(RefreshTokensError::UnsupportedOwnerKey(_))),
            "{other:?}: {error:?}"
        );
        let message = error.map_or_default(|error| error.to_string());
        let expected = if host_key_type() == "uuid" { "UUID" } else { "ULID" };
        assert!(message.contains(&format!("holds {expected} keys")), "{message}");
        assert!(matches!(
            api.list_sessions(&other).await,
            Err(RefreshTokensError::UnsupportedOwnerKey(_))
        ));
    }

    // A ULID reads in PHP's lower case too, and names the same owner.
    if host_key_type() == "ulid" {
        let lower = ModelRef::new("member", canonical.to_lowercase());
        let issued = api.issue(&lower, IssueContext::new()).await?;
        assert_eq!(issued.token.owner_id, ada.id);
        assert_eq!(issued.token.owner(), ModelRef::of(&ada));
    }

    // The factory takes the same keys.
    let made = RefreshToken::factory().for_owner(&ModelRef::of(&ada)).create().await?;
    assert_eq!(made.owner(), ModelRef::of(&ada));
    let random = RefreshToken::factory().create().await?;
    assert!(matches!(
        random.owner().id,
        refresh_tokens_for_rust_laravel::RefKey::String(_)
    ));
    Ok(())
}

#[derive(Debug, laravel::db::FromRow)]
struct Stored {
    owner_id: String,
}

#[laravel::test(app = keyed)]
async fn the_owner_column_holds_the_build_key_type(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = member("ada").await?;
    ada.issue_refresh_token(IssueContext::new()).await?;
    let stored: Vec<Stored> = laravel::db::table("refresh_tokens").select(["owner_id"]).get().await?;
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].owner_id.to_ascii_lowercase(),
        ada.id.to_string().to_ascii_lowercase()
    );
    Ok(())
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    for key_type in ["bigint", "", if host_key_type() == "uuid" { "ulid" } else { "uuid" }] {
        let error = configure(key_type)
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string());
        assert!(error.contains("REFRESH_TOKENS_KEY_TYPE"), "{key_type}: {error}");
        assert!(error.contains(&format!("expected {}", host_key_type())), "{error}");
    }
    let upper = configure(&format!(" {} ", host_key_type().to_uppercase()))
        .create()
        .boot()
        .await;
    assert!(upper.is_ok(), "the build's key type in any case boots");
}

/// Q28: a ULID `owner_id` is stored lower case, as PHP's `HasUlids` writes it, and a row PHP wrote
/// (lower case) is found by the owner's sessions.
#[cfg(feature = "ulid-keys")]
#[laravel::test(app = keyed)]
async fn ulid_owner_keys_are_stored_and_matched_lower_case(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = member("ada").await?;
    ada.issue_refresh_token(IssueContext::new()).await?;
    let stored: Vec<String> = laravel::db::table("refresh_tokens")
        .select(["owner_id"])
        .pluck("owner_id")
        .await?;
    assert_eq!(stored, vec![ada.id.to_string().to_lowercase()]);
    let members: Vec<String> = laravel::db::table("members").select(["id"]).pluck("id").await?;
    assert_eq!(members, vec![ada.id.to_string().to_lowercase()]);
    assert_eq!(ada.active_sessions().get().await?.len(), 1);
    assert_eq!(
        refresh_tokens().await?.list_sessions(&ModelRef::of(&ada)).await?.len(),
        1
    );
    Ok(())
}
