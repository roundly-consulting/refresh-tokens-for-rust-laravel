use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::{RevokeSession, SealPendingRotations};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::models::RefreshToken;
use crate::support::rows::{self, Owner};

/// Ends one of the owner's sessions by its family id (the PHP `RevokeSessionByFamilyAction`), as
/// a "your devices" screen does.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeSessionByFamily {
    revoke_session: RevokeSession,
    seal: SealPendingRotations,
}

impl RevokeSessionByFamily {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ends the owner's session `family_id`: `true` when something was revoked, `false` for an id
    /// that isn't a UUID or names nothing live.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::UnsupportedOwnerKey`](crate::RefreshTokensError::UnsupportedOwnerKey),
    /// or a database failure.
    pub async fn execute(&self, owner: &ModelRef, family_id: &str, reason: RevocationReason) -> Result<bool> {
        let owner = Owner::of(owner)?;
        let Some(family_id) = rows::family_id(family_id) else {
            return Ok(false);
        };
        let family = || rows::owned(&owner).filter(RefreshToken::for_family(family_id));

        let mut revoked = self.seal.execute(family(), reason, None).await? > 0;
        let live = family().filter(RefreshToken::active()).get().await?;
        for row in live {
            revoked = self.revoke_session.execute(row, reason).await? || revoked;
        }
        Ok(revoked)
    }
}
