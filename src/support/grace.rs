//! The rotation grace: how long after a rotation a re-presented token still counts as a benign
//! single-flight retry rather than reuse. Shared by redemption and logout-with-token.

use laravel::time::{SignedDuration, Timestamp};

use crate::config::RefreshTokensConfig;

/// Whether a token revoked at `revoked_at` is still inside the grace at `now`. A grace of `0`
/// (strict) covers nothing.
pub(crate) fn covers(revoked_at: Timestamp, now: Timestamp) -> bool {
    let grace = RefreshTokensConfig::current().rotation_grace;
    grace > 0
        && revoked_at
            .checked_add(SignedDuration::from_secs(grace))
            .is_ok_and(|end| now <= end)
}
