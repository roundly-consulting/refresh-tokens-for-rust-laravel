use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::{RevokeSession, SealPendingRotations};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::models::RefreshToken;
use crate::support::rows::{self, Owner};

/// Revokes every session of the owner except one family (the PHP
/// `RevokeAllSessionsExceptAction`), such as the session a password change was made from.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeAllSessionsExcept {
    revoke_session: RevokeSession,
    seal: SealPendingRotations,
}

impl RevokeAllSessionsExcept {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Revokes the owner's sessions except the family `keep_family_id` (compared
    /// case-insensitively; all of them when `None`); returns how many rows it sealed or revoked.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::UnsupportedOwnerKey`](crate::RefreshTokensError::UnsupportedOwnerKey),
    /// or a database failure.
    pub async fn execute(
        &self,
        owner: &ModelRef,
        keep_family_id: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64> {
        let owner = Owner::of(owner)?;
        // Compared in code, never in SQL: a malformed id must never reach a UUID column.
        let keep = keep_family_id.map(str::to_lowercase);
        let is_kept = |row: &RefreshToken| {
            keep.as_deref()
                .is_some_and(|keep| row.family_id.hyphenated().to_string() == keep)
        };

        let mut revoked = self.seal.execute(rows::owned(&owner), reason, Some(&is_kept)).await?;

        let sessions = rows::owned(&owner).filter(RefreshToken::active()).get().await?;
        for session in sessions {
            if is_kept(&session) {
                continue;
            }
            if self.revoke_session.execute(session, reason).await? {
                revoked += 1;
            }
        }
        Ok(revoked)
    }
}
