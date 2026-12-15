//! The package's errors (the PHP `RefreshTokenException` family), with the PHP twin's messages.

use package_toolkit_for_rust_laravel::config::ConfigError;

/// Everything the package can fail with.
#[derive(Debug, Clone, thiserror::Error, laravel::errors::Status)]
pub enum RefreshTokensError {
    /// A security-relevant setting or a per-issue value is unsafe (the PHP
    /// `InvalidTokenConfigurationException`).
    #[error("{0}")]
    #[status(500)]
    InvalidTokenConfiguration(InvalidTokenConfiguration),

    /// An issue may not inherit or root the family it named (the PHP
    /// `InvalidTokenFamilyException`).
    #[error("{0}")]
    #[status(422)]
    InvalidTokenFamily(InvalidTokenFamily),

    /// A session key names no row (the PHP `SessionNotFoundException`).
    #[error("No refresh-token session found for id [{0}].")]
    #[status(404)]
    SessionNotFound(i64),

    /// A device type outside [`DeviceType`](crate::DeviceType) while
    /// `REFRESH_TOKENS_DEVICE_TYPE_CAST=enum` (PHP: the enum cast refuses it).
    #[error("\"{0}\" is not a valid backing value for enum DeviceType.")]
    #[status(422)]
    InvalidDeviceType(String),

    /// An owner type the provider wasn't told about (`RefreshTokensServiceProvider::owner`), so a
    /// redeem could never check that its owner still exists.
    #[error("The owner type [{0}] isn't registered: add `.owner::<YourModel>()` to the RefreshTokensServiceProvider.")]
    #[status(500)]
    UnregisteredOwner(String),

    /// An owner whose key this build can't store: `owner_id` holds integers
    /// (`REFRESH_TOKENS_KEY_TYPE=bigint`), or UUIDs / ULIDs with the `uuid-keys` / `ulid-keys`
    /// feature, each in its canonical spelling.
    #[error("The owner [{owner}] has an unsupported key; the refresh_tokens.owner_id column holds {kind} keys.", owner = .0, kind = crate::keys::described())]
    #[status(500)]
    UnsupportedOwnerKey(String),

    /// A setting is invalid.
    #[error("{0}")]
    #[status(500)]
    InvalidConfiguration(ConfigError),

    /// A database or framework failure.
    #[error("{0}")]
    Framework(laravel::Error),
}

/// Why a setting or per-issue value is unsafe. The messages are the PHP twin's, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTokenConfiguration {
    /// `REFRESH_TOKENS_HASH_ALGO` is outside the SHA-2 allowlist.
    #[error("Unsupported refresh-tokens hash algorithm [{algorithm}]. Allowed: {}.", .allowed.join(", "))]
    UnsupportedAlgorithm {
        /// The refused name.
        algorithm: String,
        /// The allowlist.
        allowed: Vec<String>,
    },

    /// `REFRESH_TOKENS_LENGTH` is below the minimum.
    #[error("refresh-tokens token_length [{length}] is below the minimum of {minimum}.")]
    TokenLengthTooShort {
        /// The configured length.
        length: i64,
        /// The minimum.
        minimum: i64,
    },

    /// `REFRESH_TOKENS_LENGTH` is above the maximum.
    #[error("refresh-tokens token_length [{length}] is above the maximum of {maximum}.")]
    TokenLengthTooLong {
        /// The configured length.
        length: i64,
        /// The maximum.
        maximum: i64,
    },

    /// A per-issue `ttl` below one second.
    #[error("refresh-tokens issue ttl [{0}] must be at least 1 second.")]
    InvalidTtl(i64),

    /// A per-issue `absolute_ttl` below zero.
    #[error("refresh-tokens issue absoluteTtl [{0}] must be 0 (uncapped) or more seconds.")]
    InvalidAbsoluteTtl(i64),

    /// An access reference wider than its column. Only the length is reported: the reference
    /// itself is sensitive.
    #[error("refresh-tokens accessReference [{length} bytes] exceeds the {maximum}-byte access_reference column.")]
    AccessReferenceTooLong {
        /// Its length in bytes.
        length: usize,
        /// The column width.
        maximum: usize,
    },

    /// An IP address wider than the `ip_address` column (a raw forwarded-for chain, say).
    #[error("refresh-tokens ipAddress [{length} bytes] exceeds the {maximum}-byte ip_address column.")]
    IpAddressTooLong {
        /// Its length in bytes.
        length: usize,
        /// The column width.
        maximum: usize,
    },

    /// A prune window below the floor.
    #[error(
        "refresh-tokens prune window [{days}] must be at least {minimum} day(s) to preserve reuse-detection evidence."
    )]
    InvalidPruneWindow {
        /// The requested window.
        days: i64,
        /// The floor.
        minimum: i64,
    },
}

/// Why an issue may not inherit or root a family. The messages are the PHP twin's, byte for
/// byte.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTokenFamily {
    /// The family doesn't exist for this owner (or its id isn't a UUID).
    #[error("No live refresh-token family [{0}] exists for the given owner.")]
    UnknownForOwner(String),

    /// Reuse detection killed the family.
    #[error("Refresh-token family [{0}] was revoked by reuse detection and cannot be extended.")]
    ReuseRevoked(String),

    /// A revoke (a logout, a security response …) ended the family.
    #[error("Refresh-token family [{0}] was ended by a revoke and cannot be extended.")]
    Ended(String),

    /// The family is past its absolute lifetime, or its newest row expired unused.
    #[error("Refresh-token family [{0}] has expired and cannot be extended.")]
    Expired(String),

    /// A caller-chosen root id isn't a UUID.
    #[error("Refresh-token family id [{0}] is not a valid UUID.")]
    Malformed(String),

    /// A caller-chosen root id is taken.
    #[error("Refresh-token family [{0}] already exists and cannot be rooted again.")]
    AlreadyExists(String),

    /// Both `family_id` and `new_family_id` were given.
    #[error("An issue may inherit a familyId or root a newFamilyId, not both.")]
    Ambiguous,
}

impl From<laravel::Error> for RefreshTokensError {
    fn from(error: laravel::Error) -> Self {
        Self::lift(error)
    }
}

impl From<ConfigError> for RefreshTokensError {
    fn from(error: ConfigError) -> Self {
        Self::InvalidConfiguration(error)
    }
}

impl From<InvalidTokenConfiguration> for RefreshTokensError {
    fn from(error: InvalidTokenConfiguration) -> Self {
        Self::InvalidTokenConfiguration(error)
    }
}

impl From<InvalidTokenFamily> for RefreshTokensError {
    fn from(error: InvalidTokenFamily) -> Self {
        Self::InvalidTokenFamily(error)
    }
}

impl RefreshTokensError {
    /// The error as it is, when a framework error wraps one.
    #[must_use]
    pub fn lift(error: laravel::Error) -> Self {
        error.downcast_ref::<Self>().cloned().unwrap_or(Self::Framework(error))
    }
}

/// The package's result.
pub type Result<T, E = RefreshTokensError> = std::result::Result<T, E>;
