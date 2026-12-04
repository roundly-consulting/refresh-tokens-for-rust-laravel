use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::{RevokeSession, SealPendingRotations};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::models::RefreshToken;
use crate::support::rows::{self, Owner};

/// "Log out everywhere else" (the PHP `RevokeOtherSessionsAction`): every session of the owner
/// except the one paired with the current access token.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeOtherSessions {
    revoke_session: RevokeSession,
    seal: SealPendingRotations,
}

impl RevokeOtherSessions {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Revokes the owner's sessions except the one paired with `current_access_reference` (all
    /// of them when `None`); returns how many rows it sealed or revoked.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::UnsupportedOwnerKey`](crate::RefreshTokensError::UnsupportedOwnerKey),
    /// or a database failure.
    pub async fn execute(
        &self,
        owner: &ModelRef,
        current_access_reference: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64> {
        let owner = Owner::of(owner)?;
        let is_current = |row: &RefreshToken| {
            current_access_reference.is_some_and(|current| {
                row.access_reference
                    .as_ref()
                    .is_some_and(|reference| reference.matches(current))
            })
        };

        let sealed = self
            .seal
            .execute(rows::owned(&owner), reason, Some(&is_current))
            .await?;

        let sessions = rows::owned(&owner).filter(RefreshToken::active()).get().await?;
        let mut revoked = 0;
        for session in sessions {
            if is_current(&session) {
                continue;
            }
            if self.revoke_session.execute(session, reason).await? {
                revoked += 1;
            }
        }
        Ok(sealed + revoked)
    }
}
