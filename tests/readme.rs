//! The README's usage example, run as written.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    HasRefreshTokens, RevocationReason, RotationContext, issue_for, refresh_tokens, sessions,
};

use common::user;

#[laravel::test(app = common::create)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let user = user("Ada").await?;
    let access_jti = laravel::str::uuid().to_string();

    let owner = user.refresh_token_owner();
    let new = issue_for(&owner).linked_to(Some(&access_jti)).issue().await?;
    assert_eq!(new.plain_text.expose().len(), 64);

    let jti = laravel::str::uuid().to_string();
    let tokens = refresh_tokens().await?;
    let rotation = tokens
        .rotate(new.plain_text.expose(), RotationContext::new().access_reference(&jti))
        .await?;
    let rotation = rotation.ok_or_else(|| laravel::Error::msg("rotated"))?;
    assert_eq!(rotation.owner, owner);
    assert!(
        rotation
            .new_refresh_token
            .token
            .access_reference
            .as_ref()
            .is_some_and(|r| r.matches(&jti))
    );

    assert!(
        tokens
            .rotate(new.plain_text.expose(), RotationContext::new())
            .await?
            .is_none()
    );

    // The replay ended the session.
    assert!(sessions(&owner).all().await?.is_empty());
    let current = issue_for(&owner).issue().await?;
    let other = issue_for(&owner).issue().await?;
    let family_id = current.token.family_id.to_string();
    assert_eq!(sessions(&owner).all().await?.len(), 2);
    assert_eq!(
        sessions(&owner)
            .revoke_all_except(Some(&family_id), RevocationReason::LogoutAll)
            .await?,
        1
    );
    let plain_from_client = current.plain_text.expose().to_owned();
    assert!(tokens.revoke(&plain_from_client, RevocationReason::Logout).await?);
    assert!(
        !tokens
            .revoke(other.plain_text.expose(), RevocationReason::Logout)
            .await?
    );
    assert!(sessions(&owner).all().await?.is_empty());
    Ok(())
}
