//! The boundary onto crypto-for-rust-laravel: the plaintext generator and the at-rest digest.
//!
//! The digest must never change: `token_hash` holds the digest of every live token, and the
//! plaintext isn't recoverable, so a different digest would silently log every user out. The
//! PHP twin's vectors pin it (`tests/goldens/contract/wire.json`). SHA-256 is deliberate: the
//! plaintext already carries ~380 bits of entropy, so a fast, index-friendly digest is right.

use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use crypto_for_rust_laravel::random;

use crate::config::RefreshTokensConfig;
use crate::error::{InvalidTokenConfiguration, RefreshTokensError};

/// The shortest plaintext the package mints: below it a token is brute-forceable.
pub(crate) const MINIMUM_TOKEN_LENGTH: i64 = 32;

/// The longest plaintext the package mints: crypto's own ceiling.
pub(crate) const MAXIMUM_TOKEN_LENGTH: i64 = 4096;

/// The at-rest allowlist: fast, fixed-width SHA-2 digests that fit the 128-character column.
/// Crypto's SHA-1 (legacy interop) is never selectable.
pub(crate) const ALLOWED_ALGORITHMS: [HashAlgorithm; 3] =
    [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];

/// Generates plaintexts and digests them for storage and lookup.
pub(crate) struct TokenHasher<'a> {
    config: &'a RefreshTokensConfig,
}

impl<'a> TokenHasher<'a> {
    pub(crate) fn new(config: &'a RefreshTokensConfig) -> Self {
        Self { config }
    }

    /// A fresh, high-entropy, URL-safe plaintext of the configured length.
    pub(crate) fn generate(&self) -> Result<String, RefreshTokensError> {
        let length = usize::try_from(self.length()?).unwrap_or(usize::MAX);
        random::token(length).map_err(|error| laravel::Error::new(500, error).into())
    }

    /// The lower-case hex digest of `plain` (an HMAC under the pepper, when one is set).
    /// Deterministic, so a unique-index lookup finds the row.
    pub(crate) fn hash(&self, plain: &str) -> Result<String, RefreshTokensError> {
        let pepper = self.config.pepper().map(str::as_bytes);
        Ok(Digest::new(self.algorithm()?).with_pepper(plain.as_bytes(), pepper))
    }

    /// The configured plaintext length, bounds-checked.
    pub(crate) fn length(&self) -> Result<i64, InvalidTokenConfiguration> {
        let length = self.config.token_length;
        if length < MINIMUM_TOKEN_LENGTH {
            return Err(InvalidTokenConfiguration::TokenLengthTooShort {
                length,
                minimum: MINIMUM_TOKEN_LENGTH,
            });
        }
        if length > MAXIMUM_TOKEN_LENGTH {
            return Err(InvalidTokenConfiguration::TokenLengthTooLong {
                length,
                maximum: MAXIMUM_TOKEN_LENGTH,
            });
        }
        Ok(length)
    }

    /// The configured algorithm, from the allowlist. Blank reads as `sha256`.
    pub(crate) fn algorithm(&self) -> Result<HashAlgorithm, InvalidTokenConfiguration> {
        let name = match self.config.hash_algo.trim() {
            "" => "sha256",
            _ => self.config.hash_algo.as_str(),
        };
        HashAlgorithm::from_name(name)
            .filter(|algorithm| ALLOWED_ALGORITHMS.contains(algorithm))
            .ok_or_else(|| InvalidTokenConfiguration::UnsupportedAlgorithm {
                algorithm: name.to_owned(),
                allowed: allowed_algorithms(),
            })
    }

    /// Checks the algorithm and the length, as boot does.
    pub(crate) fn check(&self) -> Result<(), InvalidTokenConfiguration> {
        self.algorithm()?;
        self.length()?;
        Ok(())
    }
}

/// The allowlist as names (`sha256`, `sha384`, `sha512`).
pub(crate) fn allowed_algorithms() -> Vec<String> {
    ALLOWED_ALGORITHMS
        .iter()
        .map(|algorithm| algorithm.as_str().to_owned())
        .collect()
}
