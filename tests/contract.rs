//! The PHP twin's contract fixtures: the schema, the at-rest digests, the token shape, the stored
//! enum values and every message, byte for byte.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::model::update;
use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{
    DeviceType, InvalidTokenConfiguration, InvalidTokenFamily, IssueContext, RedemptionFailure, RefreshToken,
    RefreshTokensConfig, RefreshTokensError, RevocationReason, TokenHash, refresh_tokens,
};
use serde_json::{Value, json};

use common::{DIR, owner, user};

const FAMILY: &str = "0190a5c4-1111-7000-8000-000000000001";

#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_twin(app: Application) -> laravel::Result<()> {
    let _ = &app;
    // The golden is the PHP twin's SQLite schema; the PostgreSQL leg checks behaviour only.
    if !common::on_sqlite()? {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(DIR, "contract/schema.sqlite.json", &["refresh_tokens"])
        .await
}

/// Proves the at-rest digest: a row holding the PHP twin's digest of the golden plaintext is
/// found and redeemed by that plaintext, under the configured algorithm and pepper.
async fn the_php_digest_redeems(algorithm: &str, peppered: bool) -> laravel::Result<()> {
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/wire.json");
    let hash = &golden["hash"];
    let plaintext = hash["plaintext"].as_str().unwrap_or_default();
    let variant = if peppered { "peppered" } else { "plain" };
    let digest = hash["digests"][algorithm][variant]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let pepper = RefreshTokensConfig::current()
        .hash_key
        .map(|key| key.expose().to_owned());
    assert_eq!(pepper.is_some(), peppered);
    if peppered {
        // Used verbatim: never trimmed, the non-breaking space kept.
        assert_eq!(pepper.as_deref(), hash["pepper"].as_str());
    }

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
        "{algorithm} {variant}"
    );
    Ok(())
}

macro_rules! digest_case {
    ($name:ident, $app:ident, $algorithm:literal, $peppered:literal) => {
        fn $app() -> Application {
            let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/wire.json");
            let pepper = golden["hash"]["pepper"].as_str().unwrap_or_default().to_owned();
            let mut envs = vec![("REFRESH_TOKENS_HASH_ALGO", $algorithm)];
            if $peppered {
                envs.push(("REFRESH_TOKENS_HASH_KEY", pepper.as_str()));
            }
            common::configure_with(&envs).create()
        }

        #[laravel::test(app = $app)]
        async fn $name(app: Application) -> laravel::Result<()> {
            let _ = &app;
            the_php_digest_redeems($algorithm, $peppered).await
        }
    };
}

digest_case!(the_sha256_digest_matches_php, create_sha256, "sha256", false);
digest_case!(
    the_peppered_sha256_digest_matches_php,
    create_sha256_peppered,
    "sha256",
    true
);
digest_case!(the_sha384_digest_matches_php, create_sha384, "sha384", false);
digest_case!(
    the_peppered_sha384_digest_matches_php,
    create_sha384_peppered,
    "sha384",
    true
);
digest_case!(the_sha512_digest_matches_php, create_sha512, "sha512", false);
digest_case!(
    the_peppered_sha512_digest_matches_php,
    create_sha512_peppered,
    "sha512",
    true
);

fn message(error: impl Into<RefreshTokensError>) -> String {
    error.into().to_string()
}

#[laravel::test(app = common::create)]
async fn the_wire_shapes_match_the_php_twin(app: Application) -> laravel::Result<()> {
    let golden = testing_for_rust_laravel::goldens::json(DIR, "contract/wire.json");
    let issued = refresh_tokens()
        .await?
        .issue(&owner(&user("Ada").await?), IssueContext::new())
        .await?;
    let plain = issued.plain_text.expose();
    assert!(
        plain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "base64url only"
    );

    let invalid = app.command("refresh-tokens:prune --days=0").await;
    invalid.assert_exit_code(1);
    let pruned = app.command("refresh-tokens:prune").await;
    pruned.assert_successful();

    let values = |cases: Vec<Value>| Value::Array(cases);
    let actual = json!({
        "hash": golden["hash"].clone(),
        "token": {
            "default_length": RefreshTokensConfig::current().token_length,
            "generated_length": plain.len(),
            "minimum_length": 32,
            "maximum_length": 4096,
            "crypto_minimum_length": 32,
            "access_reference_max_bytes": 64,
        },
        "enums": {
            "revocation_reason": values(
                [
                    RevocationReason::Rotated,
                    RevocationReason::Logout,
                    RevocationReason::LogoutAll,
                    RevocationReason::ReuseDetected,
                    RevocationReason::Expired,
                    RevocationReason::Manual,
                    RevocationReason::CredentialsChanged,
                    RevocationReason::AccountDisabled,
                    RevocationReason::SessionLimit,
                    RevocationReason::Security,
                ]
                .iter()
                .map(|case| json!(case))
                .collect()
            ),
            "device_type": values(DeviceType::ALL.iter().map(|case| json!(case)).collect()),
            "redemption_failure": values(
                [RedemptionFailure::None, RedemptionFailure::Superseded, RedemptionFailure::Refused]
                    .iter()
                    .map(|case| json!(case))
                    .collect()
            ),
        },
        "errors": {
            "unsupported_algorithm": message(InvalidTokenConfiguration::UnsupportedAlgorithm {
                algorithm: "md5".to_owned(),
                allowed: vec!["sha256".to_owned(), "sha384".to_owned(), "sha512".to_owned()],
            }),
            "token_length_too_short": message(InvalidTokenConfiguration::TokenLengthTooShort { length: 16, minimum: 32 }),
            "token_length_too_long": message(InvalidTokenConfiguration::TokenLengthTooLong { length: 5000, maximum: 4096 }),
            "invalid_ttl": message(InvalidTokenConfiguration::InvalidTtl(0)),
            "invalid_absolute_ttl": message(InvalidTokenConfiguration::InvalidAbsoluteTtl(-1)),
            "access_reference_too_long": message(InvalidTokenConfiguration::AccessReferenceTooLong { length: 65, maximum: 64 }),
            "ip_address_too_long": message(InvalidTokenConfiguration::IpAddressTooLong { length: 46, maximum: 45 }),
            "invalid_prune_window": message(InvalidTokenConfiguration::InvalidPruneWindow { days: 0, minimum: 1 }),
            // PHP-only: a config value that isn't a string can't come from an environment variable.
            "not_a_string": golden["errors"]["not_a_string"].clone(),
            "family_unknown_for_owner": message(InvalidTokenFamily::UnknownForOwner(FAMILY.to_owned())),
            "family_reuse_revoked": message(InvalidTokenFamily::ReuseRevoked(FAMILY.to_owned())),
            "family_ended": message(InvalidTokenFamily::Ended(FAMILY.to_owned())),
            "family_expired": message(InvalidTokenFamily::Expired(FAMILY.to_owned())),
            "family_malformed": message(InvalidTokenFamily::Malformed("not-a-uuid".to_owned())),
            "family_already_exists": message(InvalidTokenFamily::AlreadyExists(FAMILY.to_owned())),
            "family_ambiguous": message(InvalidTokenFamily::Ambiguous),
            "session_not_found": RefreshTokensError::SessionNotFound(42).to_string(),
        },
        "prune": {
            "minimum_days": 1,
            "default_days": RefreshTokensConfig::current().prune_after,
            "invalid_days_option": invalid.error_output().trim(),
            "pruned": pruned.error_output().trim(),
        },
    });

    // Laravel Rust writes informational lines to stderr (PHP: stdout); the text is the same.
    assert_eq!(actual, golden);
    Ok(())
}
