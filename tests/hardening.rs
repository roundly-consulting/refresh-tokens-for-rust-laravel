//! W3 review fixes: PHP's pepper trim set, a broken revoker binding, and `Debug` redaction.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;

use laravel::model::update;
use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    AccessTokenRevoker, IssueContext, RefreshToken, RevocationReason, TokenHash, refresh_tokens, session,
};

use common::{DIR, owner, user};

/// Proves the pepper of `blank_like_peppers[index]` is (or isn't) a pepper exactly as PHP's
/// `trim()` decides: the PHP digest of the golden plaintext redeems.
async fn the_php_blank_like_digest_redeems(index: usize) -> laravel::Result<()> {
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/wire.json");
    let plaintext = golden["hash"]["plaintext"].as_str().unwrap_or_default();
    let digest = golden["hash"]["blank_like_peppers"][index]["sha256"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    let ada = user("Ada").await?;
    let row = RefreshToken::factory().for_owner(&owner(&ada)).create().await?;
    let mut stored = row.clone();
    update!(stored {
        token_hash: TokenHash::new(digest)
    })
    .await?;

    let redeemed = refresh_tokens().await?.redeem(plaintext, None).await?;
    assert_eq!(
        redeemed.map(|result| result.redeemed_token.id),
        Some(row.id),
        "blank-like pepper #{index}"
    );
    Ok(())
}

macro_rules! blank_like_case {
    ($name:ident, $app:ident, $index:literal) => {
        fn $app() -> Application {
            let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/wire.json");
            let pepper = golden["hash"]["blank_like_peppers"][$index]["pepper"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            common::configure_with(&[("REFRESH_TOKENS_HASH_KEY", pepper.as_str())]).create()
        }

        #[laravel::test(app = $app)]
        async fn $name(app: Application) -> laravel::Result<()> {
            let _ = &app;
            the_php_blank_like_digest_redeems($index).await
        }
    };
}

blank_like_case!(an_nbsp_and_em_space_pepper_is_a_pepper, nbsp_pepper, 0);
blank_like_case!(a_php_whitespace_pepper_is_none, php_whitespace_pepper, 1);
blank_like_case!(a_nul_pepper_is_none, nul_pepper, 2);
blank_like_case!(a_form_feed_pepper_is_a_pepper, form_feed_pepper, 3);

fn broken_revoker() -> Application {
    common::configure()
        .with_services(|app| {
            app.singleton_as(|_| async {
                Err::<Arc<dyn AccessTokenRevoker>, _>(laravel::Error::msg("the denylist cache is down"))
            });
        })
        .create()
}

/// A host revoker that fails to resolve is an error, never a silent success that leaves the
/// access token alive (PHP's container throws).
#[laravel::test(app = broken_revoker)]
async fn a_revoker_that_fails_to_resolve_fails_the_revoke(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada").await?;
    let issued = refresh_tokens()
        .await?
        .issue(&owner(&ada), IssueContext::new().access_reference("acc-a"))
        .await?;
    let revoked = session(issued.token.id).revoke(RevocationReason::Manual).await;
    assert!(
        revoked
            .as_ref()
            .is_err_and(|error| error.to_string().contains("denylist cache is down")),
        "{revoked:?}"
    );
    Ok(())
}

/// The at-rest digest never prints in `Debug`.
#[laravel::test(app = common::create)]
async fn the_token_hash_is_redacted_in_debug(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let ada = user("Ada").await?;
    let issued = refresh_tokens().await?.issue(&owner(&ada), IssueContext::new()).await?;
    let digest: String = laravel::db::table("refresh_tokens")
        .filter(laravel::db::col("id").eq(issued.token.id))
        .value("token_hash")
        .await?
        .unwrap_or_default();
    assert_eq!(digest.len(), 64);
    for debug in [format!("{issued:?}"), format!("{:?}", issued.token)] {
        assert!(!debug.contains(&digest), "{debug}");
    }
    Ok(())
}
