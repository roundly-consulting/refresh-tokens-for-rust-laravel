use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::error::Result;
use crate::models::RefreshToken;
use crate::support::rows::{self, Owner};

/// The owner's live sessions, newest first (the PHP `ListSessionsAction`): one row per live
/// token.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListSessions;

impl ListSessions {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The owner's redeemable rows, newest first.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::UnsupportedOwnerKey`](crate::RefreshTokensError::UnsupportedOwnerKey),
    /// or a database failure.
    pub async fn execute(&self, owner: &ModelRef) -> Result<Vec<RefreshToken>> {
        let owner = Owner::of(owner)?;
        Ok(rows::owned(&owner)
            .filter(RefreshToken::active())
            .latest(RefreshToken::created_at)
            .latest(RefreshToken::id)
            .get()
            .await?)
    }
}
