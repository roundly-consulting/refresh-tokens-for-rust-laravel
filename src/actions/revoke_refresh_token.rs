use crate::actions::{RevokeSession, RevokeTokenFamily, SealPendingRotations};
use crate::config::RefreshTokensConfig;
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::models::{RefreshToken, TokenHash};
use crate::support::hasher::TokenHasher;
use crate::support::{grace, rows};

/// Logs a session out by its plaintext refresh token (the PHP `RevokeRefreshTokenAction`).
///
/// A live token is revoked with `reason`. A token rotated before (or while) the logout ran ends
/// the lineage it was rotated into: outside the grace that is reuse (the family kill), inside it
/// the lineage is sealed and its live rows revoked with `reason`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeRefreshToken {
    revoke_session: RevokeSession,
    revoke_family: RevokeTokenFamily,
    seal: SealPendingRotations,
}

impl RevokeRefreshToken {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ends the session `plain` belongs to: `true` when something was revoked.
    ///
    /// # Errors
    ///
    /// An invalid hash setting, or a database failure.
    pub async fn execute(&self, plain: &str, reason: RevocationReason) -> Result<bool> {
        let config = RefreshTokensConfig::current();
        let digest = TokenHasher::new(&config).hash(plain)?;
        let Some(row) = rows::tokens()
            .filter(RefreshToken::token_hash.eq(TokenHash::new(digest.as_str())))
            .first()
            .await?
            .filter(|row| row.digest_matches(&digest))
        else {
            return Ok(false);
        };

        // Expired unused: its session already ended, so there is nothing to end. A spent
        // (rotated) expired token still takes the path below: its session lives on in the row it
        // was rotated into.
        if row.revoked_at.is_none() && row.expires_at <= laravel::now().timestamp() {
            return Ok(false);
        }

        if !was_rotated(&row) && self.revoke_session.execute(&row, reason).await? {
            return Ok(true);
        }

        // Rotated before the lookup, or by a refresh racing this logout between the lookup and the
        // claim: re-read, so the lineage it was rotated into is ended.
        match rows::by_id(row.id).first().await? {
            Some(row) if was_rotated(&row) => self.end_rotated_lineage(&row, reason).await,
            _ => Ok(false),
        }
    }

    async fn end_rotated_lineage(&self, row: &RefreshToken, reason: RevocationReason) -> Result<bool> {
        let now = laravel::now().timestamp();
        let benign = row.revoked_at.is_some_and(|revoked_at| grace::covers(revoked_at, now));

        // Reuse: the theft response, exactly as a replay at redeem gets it.
        if !benign {
            return Ok(self.revoke_family.execute(row).await? > 0);
        }

        // Seal first, like every session revoke: a replacement inserted before the seal looks is
        // caught by the sweep below, one inserted after finds its family sealed.
        let mut revoked = self.seal.execute(rows::lineage(row), reason, None).await? > 0;
        let live = rows::lineage(row).filter(RefreshToken::active()).get().await?;
        for member in live {
            revoked = self.revoke_session.execute(member, reason).await? || revoked;
        }
        Ok(revoked)
    }
}

fn was_rotated(row: &RefreshToken) -> bool {
    row.revoked_at.is_some() && row.revoked_reason == Some(RevocationReason::Rotated)
}
