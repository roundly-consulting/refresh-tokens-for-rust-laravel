//! The retention window every prune path shares (`prune()` and `refresh-tokens:prune`).
//!
//! It never drops below one day: pruning a token revoked minutes ago would destroy
//! reuse-detection evidence (re-presented, it finds no row and fires no family revoke).

use laravel::time::{SignedDuration, Timestamp};

use crate::config::RefreshTokensConfig;

/// The floor, in days.
pub(crate) const MINIMUM_DAYS: i64 = 1;

/// Rows revoked or expired before this instant are prunable: `days` (or the configured window)
/// before now.
pub(crate) fn cutoff(days: Option<i64>) -> Timestamp {
    let days = days.unwrap_or_else(|| RefreshTokensConfig::current().prune_after);
    let now = laravel::now().timestamp();
    days.checked_mul(86_400)
        .and_then(|seconds| now.checked_sub(SignedDuration::from_secs(seconds)).ok())
        .unwrap_or(Timestamp::MIN)
}
