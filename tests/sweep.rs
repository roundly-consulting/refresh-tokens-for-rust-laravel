//! Fleet sweep pins: no panic outside an application, canonical owner keys only.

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
