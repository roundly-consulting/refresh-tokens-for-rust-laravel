//! The package settings (`REFRESH_TOKENS_*`).

use std::fmt;
use std::str::FromStr;

use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::{ConfigError, Secret};

use crate::error::{InvalidTokenConfiguration, RefreshTokensError};
use crate::support::hasher::TokenHasher;
use crate::support::prune_window::MINIMUM_DAYS;

/// The package's settings, read from the environment (the PHP twin's `config/refresh-tokens.php`).
///
/// The env names are the PHP twin's. `REFRESH_TOKENS_DEVICE_TYPE_CAST`, which PHP sets only in
/// the config file, gets its own variable, and hosts may change any setting in code with
/// `config.section_mut::<RefreshTokensConfig>()`. Every value is checked when the application
/// boots, so a typo stops the boot instead of quietly weakening the token store.
#[derive(Clone, Debug, Section)]
pub struct RefreshTokensConfig {
    /// Run the package migration (`REFRESH_TOKENS_RUN_MIGRATIONS`); off when the host copies it.
    #[env("REFRESH_TOKENS_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,

    /// The table (`REFRESH_TOKENS_TABLE`). Table names are compile-time in Laravel Rust, so only
    /// `refresh_tokens` is accepted.
    #[env("REFRESH_TOKENS_TABLE", default = "refresh_tokens")]
    pub table: String,

    /// The key type shared by every owner model (`REFRESH_TOKENS_KEY_TYPE`: `bigint`, `uuid` or
    /// `ulid`, trimmed, any case; blank means `bigint`). It must be the type this build stores
    /// ([`host_key_type`](crate::host_key_type)): `uuid` and `ulid` need the `uuid-keys` /
    /// `ulid-keys` feature.
    #[env("REFRESH_TOKENS_KEY_TYPE", default = "bigint")]
    pub key_type: String,

    /// How `device_type` is stored (`REFRESH_TOKENS_DEVICE_TYPE_CAST`): `enum`, the
    /// [`DeviceType`](crate::DeviceType) values only (the default, PHP's `DeviceType::class`), or
    /// `string`, any value verbatim.
    #[env("REFRESH_TOKENS_DEVICE_TYPE_CAST", default = "enum")]
    pub device_type_cast: DeviceTypeCast,

    /// The sliding lifetime in seconds (`REFRESH_TOKENS_TTL`, at least 1; 30 days).
    #[env("REFRESH_TOKENS_TTL", default = 2_592_000)]
    pub ttl: i64,

    /// The absolute session cap in seconds (`REFRESH_TOKENS_ABSOLUTE_TTL`; 90 days). `0` disables
    /// it.
    #[env("REFRESH_TOKENS_ABSOLUTE_TTL", default = 7_776_000)]
    pub absolute_ttl: i64,

    /// The plaintext length in base64url characters (`REFRESH_TOKENS_LENGTH`, 32 to 4096).
    #[env("REFRESH_TOKENS_LENGTH", default = 64)]
    pub token_length: i64,

    /// The at-rest digest (`REFRESH_TOKENS_HASH_ALGO`): `sha256`, `sha384` or `sha512`.
    #[env("REFRESH_TOKENS_HASH_ALGO", default = "sha256")]
    pub hash_algo: String,

    /// The optional HMAC pepper (`REFRESH_TOKENS_HASH_KEY`). Blank or whitespace-only means none;
    /// a real pepper is used verbatim. Changing it invalidates every stored token.
    #[env("REFRESH_TOKENS_HASH_KEY")]
    pub hash_key: Option<Secret>,

    /// Seconds a losing concurrent redemption stays benign (`REFRESH_TOKENS_ROTATION_GRACE`).
    /// `0` is strict: any presentation of a rotated token is reuse.
    #[env("REFRESH_TOKENS_ROTATION_GRACE", default = 0)]
    pub rotation_grace: i64,

    /// Days past revoke or expiry a row is kept before pruning (`REFRESH_TOKENS_PRUNE_AFTER`, at
    /// least 1).
    #[env("REFRESH_TOKENS_PRUNE_AFTER", default = 30)]
    pub prune_after: i64,
}

impl RefreshTokensConfig {
    /// The settings of the running application; the defaults outside one.
    pub fn current() -> Self {
        if laravel::context::Context::current().is_none() {
            return Self::from_env(&laravel::config::Env::default());
        }
        laravel::config().section::<Self>().clone()
    }

    /// Checks the settings together, as the PHP twin's strict readers do one by one.
    ///
    /// # Errors
    ///
    /// The first problem: a table other than `refresh_tokens`, a key type other than the one this
    /// build stores,
    /// an out-of-range lifetime, grace or prune window, or a hash algorithm or token length the
    /// token store refuses (with the PHP twin's messages).
    pub fn validate(&self) -> Result<(), RefreshTokensError> {
        if !matches!(self.table.trim(), "" | "refresh_tokens") {
            return Err(ConfigError::invalid(
                "REFRESH_TOKENS_TABLE",
                &self.table,
                "expected refresh_tokens (table names are fixed at compile time in Laravel Rust)",
            )
            .into());
        }
        let key_type = match self.key_type.trim().to_ascii_lowercase().as_str() {
            "" => "bigint".to_owned(),
            other => other.to_owned(),
        };
        if !matches!(key_type.as_str(), "bigint" | "uuid" | "ulid") {
            return Err(ConfigError::invalid(
                "REFRESH_TOKENS_KEY_TYPE",
                &self.key_type,
                "expected one of bigint, uuid, ulid",
            )
            .into());
        }
        if key_type != crate::keys::host_key_type() {
            return Err(ConfigError::invalid(
                "REFRESH_TOKENS_KEY_TYPE",
                &self.key_type,
                format!(
                    "expected {}, the owner key type this build stores (enable the `uuid-keys` or `ulid-keys` feature for another)",
                    crate::keys::host_key_type()
                ),
            )
            .into());
        }
        at_least("REFRESH_TOKENS_TTL", self.ttl, 1)?;
        at_least("REFRESH_TOKENS_ABSOLUTE_TTL", self.absolute_ttl, 0)?;
        at_least("REFRESH_TOKENS_ROTATION_GRACE", self.rotation_grace, 0)?;
        if self.prune_after < MINIMUM_DAYS {
            return Err(InvalidTokenConfiguration::InvalidPruneWindow {
                days: self.prune_after,
                minimum: MINIMUM_DAYS,
            }
            .into());
        }
        TokenHasher::new(self).check()?;
        Ok(())
    }

    /// The configured pepper, when one is set: blank or whitespace-only means none, with PHP
    /// `trim()`'s whitespace (space, tab, LF, CR, NUL, vertical tab), so both twins agree on which
    /// key is a pepper. A non-breaking space is a pepper, as in PHP. (PHP 8.6's `trim()` also
    /// strips a form feed; this follows PHP 8.4 and 8.5, so a form-feed-only key is a pepper here.)
    pub(crate) fn pepper(&self) -> Option<&str> {
        self.hash_key
            .as_ref()
            .map(Secret::expose)
            .filter(|pepper| !pepper.trim_matches(PHP_WHITESPACE).is_empty())
    }
}

/// The characters PHP's `trim()` strips by default.
const PHP_WHITESPACE: &[char] = &[' ', '\t', '\n', '\r', '\0', '\x0B'];

fn at_least(key: &str, value: i64, minimum: i64) -> Result<(), ConfigError> {
    if value < minimum {
        return Err(ConfigError::invalid(
            key,
            value,
            format!("expected an integer of at least {minimum}"),
        ));
    }
    Ok(())
}

/// How the `device_type` column is written (the PHP `device_type_cast`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceTypeCast {
    /// Only [`DeviceType`](crate::DeviceType) values (PHP's `DeviceType::class` cast).
    #[default]
    Enum,
    /// Any value, verbatim (PHP's `'string'` cast).
    String,
}

impl FromStr for DeviceTypeCast {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "" | "enum" | "DeviceType" => Ok(Self::Enum),
            "string" => Ok(Self::String),
            other => Err(format!("expected one of [enum, string], got [{other}]")),
        }
    }
}

impl fmt::Display for DeviceTypeCast {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Enum => "enum",
            Self::String => "string",
        })
    }
}

impl From<&str> for DeviceTypeCast {
    /// A default written in code.
    ///
    /// # Panics
    ///
    /// Panics on an invalid default: a bug in the package.
    fn from(value: &str) -> Self {
        match value.parse() {
            Ok(parsed) => parsed,
            Err(error) => panic!("the default `{value}` is invalid: {error}"),
        }
    }
}
