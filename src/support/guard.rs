//! The database-free half of an issue's validation: the per-issue lifetimes, the access
//! reference's width, and the settings every issue falls back to.
//!
//! Rotation runs it BEFORE its redeem: the redeem's claim is never rolled back (un-claiming would
//! reopen double-spend), so an error the issue raised after it would spend the presented token
//! with no replacement, and the client's retry would count as reuse.

use crate::config::RefreshTokensConfig;
use crate::error::InvalidTokenConfiguration;
use crate::support::hasher::TokenHasher;

/// The width of `access_reference`, in bytes.
pub(crate) const ACCESS_REFERENCE_LENGTH: usize = crate::schema::ACCESS_REFERENCE_LENGTH as usize;

/// The width of `ip_address`, in bytes.
pub(crate) const IP_ADDRESS_LENGTH: usize = crate::schema::IP_ADDRESS_LENGTH as usize;

/// Refuses what an issue would refuse without a query.
pub(crate) fn assert_can_issue(
    config: &RefreshTokensConfig,
    ttl: Option<i64>,
    absolute_ttl: Option<i64>,
    access_reference: Option<&str>,
    ip_address: Option<&str>,
) -> Result<(), InvalidTokenConfiguration> {
    if let Some(ttl) = ttl
        && ttl < 1
    {
        return Err(InvalidTokenConfiguration::InvalidTtl(ttl));
    }
    if let Some(absolute_ttl) = absolute_ttl
        && absolute_ttl < 0
    {
        return Err(InvalidTokenConfiguration::InvalidAbsoluteTtl(absolute_ttl));
    }
    // Bytes, not characters: never more than the column holds on any engine.
    if let Some(reference) = access_reference
        && reference.len() > ACCESS_REFERENCE_LENGTH
    {
        return Err(InvalidTokenConfiguration::AccessReferenceTooLong {
            length: reference.len(),
            maximum: ACCESS_REFERENCE_LENGTH,
        });
    }
    // A wider one fails the insert on PostgreSQL and strict MySQL: after a rotation's claim, that
    // spends the presented token with no replacement.
    if let Some(ip_address) = ip_address
        && ip_address.len() > IP_ADDRESS_LENGTH
    {
        return Err(InvalidTokenConfiguration::IpAddressTooLong {
            length: ip_address.len(),
            maximum: IP_ADDRESS_LENGTH,
        });
    }
    TokenHasher::new(config).check()
}
