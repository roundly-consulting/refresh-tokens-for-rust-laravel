//! The settings: defaults, and every unsafe value stops the boot with the PHP twin's message.

// Integer-keyed owners: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use refresh_tokens_for_rust_laravel::{DeviceTypeCast, RefreshTokensConfig};

#[laravel::test]
async fn the_test_application_boots() {
    common::create().boot().await.unwrap_or_else(|error| panic!("{error}"));
}

#[laravel::test(app = common::create)]
// The harness runs async bodies only.
#[allow(clippy::unused_async)]
async fn the_defaults_are_the_php_twins(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let config = RefreshTokensConfig::current();
    assert!(config.run_migrations);
    assert_eq!(config.table, "refresh_tokens");
    assert_eq!(config.key_type, "bigint");
    assert_eq!(config.device_type_cast, DeviceTypeCast::Enum);
    assert_eq!(config.ttl, 2_592_000);
    assert_eq!(config.absolute_ttl, 7_776_000);
    assert_eq!(config.token_length, 64);
    assert_eq!(config.hash_algo, "sha256");
    assert!(config.hash_key.is_none());
    assert_eq!(config.rotation_grace, 0);
    assert_eq!(config.prune_after, 30);
    assert!(config.validate().is_ok());
    Ok(())
}

async fn boot_error(envs: &[(&str, &str)]) -> String {
    common::configure_with(envs)
        .create()
        .boot()
        .await
        .err()
        .map_or_default(|error| error.to_string())
}

#[laravel::test]
async fn an_unknown_algorithm_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_HASH_ALGO", "md5")]).await;
    assert!(
        error.contains("Unsupported refresh-tokens hash algorithm [md5]. Allowed: sha256, sha384, sha512."),
        "{error}"
    );
}

#[laravel::test]
async fn sha1_is_never_selectable() {
    let error = boot_error(&[("REFRESH_TOKENS_HASH_ALGO", "sha1")]).await;
    assert!(
        error.contains("Unsupported refresh-tokens hash algorithm [sha1]"),
        "{error}"
    );
}

#[laravel::test]
async fn a_short_token_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_LENGTH", "16")]).await;
    assert!(
        error.contains("refresh-tokens token_length [16] is below the minimum of 32."),
        "{error}"
    );
}

#[laravel::test]
async fn a_long_token_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_LENGTH", "5000")]).await;
    assert!(
        error.contains("refresh-tokens token_length [5000] is above the maximum of 4096."),
        "{error}"
    );
}

#[laravel::test]
async fn a_sub_day_prune_window_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_PRUNE_AFTER", "0")]).await;
    assert!(
        error.contains("must be at least 1 day(s) to preserve reuse-detection evidence"),
        "{error}"
    );
}

#[laravel::test]
async fn a_zero_ttl_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_TTL", "0")]).await;
    assert!(error.contains("REFRESH_TOKENS_TTL"), "{error}");
}

#[laravel::test]
async fn a_negative_absolute_ttl_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_ABSOLUTE_TTL", "-1")]).await;
    assert!(error.contains("REFRESH_TOKENS_ABSOLUTE_TTL"), "{error}");
}

#[laravel::test]
async fn a_negative_grace_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_ROTATION_GRACE", "-5")]).await;
    assert!(error.contains("REFRESH_TOKENS_ROTATION_GRACE"), "{error}");
}

#[laravel::test]
async fn a_custom_table_stops_the_boot() {
    let error = boot_error(&[("REFRESH_TOKENS_TABLE", "tokens")]).await;
    assert!(error.contains("REFRESH_TOKENS_TABLE"), "{error}");
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    // The default build stores integer owner keys: uuid and ulid need their features.
    for key_type in ["uuid", "ULID"] {
        let error = boot_error(&[("REFRESH_TOKENS_KEY_TYPE", key_type)]).await;
        assert!(error.contains("REFRESH_TOKENS_KEY_TYPE"), "{error}");
        assert!(error.contains("expected bigint"), "{error}");
        assert!(error.contains("`uuid-keys` or `ulid-keys` feature"), "{error}");
    }
    let error = boot_error(&[("REFRESH_TOKENS_KEY_TYPE", "string")]).await;
    assert!(error.contains("expected one of bigint, uuid, ulid"), "{error}");
}

#[test]
fn an_unknown_device_cast_stops_the_build() {
    // An unparsable environment panics while the application is built.
    let built =
        std::panic::catch_unwind(|| common::configure_with(&[("REFRESH_TOKENS_DEVICE_TYPE_CAST", "json")]).create());
    assert!(built.is_err());
}

fn create_tuned() -> Application {
    common::configure_with(&[
        ("REFRESH_TOKENS_TABLE", "  "),
        ("REFRESH_TOKENS_KEY_TYPE", "BigInt"),
        ("REFRESH_TOKENS_HASH_ALGO", "sha384"),
        ("REFRESH_TOKENS_DEVICE_TYPE_CAST", "string"),
        ("REFRESH_TOKENS_RUN_MIGRATIONS", "true"),
    ])
    .create()
}

// The harness runs async bodies only.
#[allow(clippy::unused_async)]
#[laravel::test(app = create_tuned)]
async fn blank_and_cased_values_read_as_their_defaults(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let config = RefreshTokensConfig::current();
    assert_eq!(config.device_type_cast, DeviceTypeCast::String);
    assert_eq!(config.device_type_cast.to_string(), "string");
    assert!(config.validate().is_ok());
    // The pepper never prints.
    assert!(!format!("{config:?}").contains("pepper"));
    Ok(())
}

fn create_peppered() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_HASH_KEY", "super-secret-pepper")]).create()
}

// The harness runs async bodies only.
#[allow(clippy::unused_async)]
#[laravel::test(app = create_peppered)]
async fn the_pepper_is_redacted(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let config = RefreshTokensConfig::current();
    assert!(!format!("{config:?}").contains("super-secret-pepper"));
    Ok(())
}
