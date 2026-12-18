//! Fleet sweep pins: no panic outside an application, canonical owner keys only.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use common::user;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::app::NoApplication;
use refresh_tokens_for_rust_laravel::{IssueContext, ModelRef, RefreshTokensError, refresh_tokens};

#[tokio::test]
async fn the_helper_is_an_error_outside_an_application() {
    let error = refresh_tokens().await.err().unwrap_or_else(|| panic!("resolved"));
    let RefreshTokensError::Framework(error) = error else {
        panic!("{error:?}");
    };
    assert!(error.downcast_ref::<NoApplication>().is_some());
}

#[laravel::test(app = common::create)]
async fn only_a_canonical_owner_key_names_the_owner(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada").await?;
    let api = refresh_tokens().await?;
    for spelling in [format!("0{}", ada.id), format!("+{}", ada.id), format!(" {}", ada.id)] {
        let owner = ModelRef::new("user", spelling.as_str());
        let issued = api.issue(&owner, IssueContext::new()).await;
        assert!(
            matches!(issued, Err(RefreshTokensError::UnsupportedOwnerKey(_))),
            "{spelling}: {issued:?}"
        );
    }
    let canonical = ModelRef::new("user", ada.id.to_string().as_str());
    api.issue(&canonical, IssueContext::new()).await?;
    assert_eq!(api.list_sessions(&ModelRef::new("user", ada.id)).await?.len(), 1);
    Ok(())
}

#[test]
fn the_config_is_the_defaults_outside_an_application() {
    let config = refresh_tokens_for_rust_laravel::RefreshTokensConfig::current();
    assert_eq!(config.rotation_grace, 0);
    assert_eq!(config.prune_after, 30);
}

fn create_for_ddl() -> Application {
    common::create_for_ddl(common::provider(), "refresh_tokens_blueprint")
}

#[laravel::test(app = create_for_ddl)]
async fn the_blueprint_helpers_reproduce_the_table(app: Application) -> laravel::Result<()> {
    use refresh_tokens_for_rust_laravel::schema;
    common::fresh(&app).await;
    laravel::db::transaction(async |tx| {
        tx.schema().create("adopted_tokens", schema::columns).await?;
        tx.schema()
            .create("legacy_tokens", |table| {
                table.id();
            })
            .await?;
        tx.schema().alter("legacy_tokens", schema::add_session_columns).await?;
        for column in [
            "owner_type",
            "owner_id",
            "token_hash",
            "family_id",
            "access_reference",
            "meta",
            "deleted_at",
        ] {
            assert!(tx.schema().has_column("adopted_tokens", column).await?, "{column}");
        }
        for column in ["family_started_at", "absolute_expires_at", "meta"] {
            assert!(tx.schema().has_column("legacy_tokens", column).await?, "{column}");
        }
        assert!(!tx.schema().has_column("legacy_tokens", "token_hash").await?);
        Ok(())
    })
    .await
}

#[test]
fn the_enum_helpers_are_re_exported() {
    use refresh_tokens_for_rust_laravel::{DeviceType, Helpers as _, RevocationReason};
    assert!(!DeviceType::to_options().is_empty());
    assert!(!RevocationReason::to_options().is_empty());
}
