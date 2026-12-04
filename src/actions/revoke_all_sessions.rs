use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::RevokeOtherSessions;
use crate::enums::RevocationReason;
use crate::error::Result;

/// "Log out everywhere" (the PHP `RevokeAllSessionsAction`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeAllSessions {
    revoke_others: RevokeOtherSessions,
}

impl RevokeAllSessions {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Revokes every session of the owner; returns how many rows it sealed or revoked.
    ///
    /// # Errors
    ///
    /// As [`RevokeOtherSessions::execute`].
    pub async fn execute(&self, owner: &ModelRef, reason: RevocationReason) -> Result<u64> {
        self.revoke_others.execute(owner, None, reason).await
    }
}
