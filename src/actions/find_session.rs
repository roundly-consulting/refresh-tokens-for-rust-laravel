use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::error::Result;
use crate::models::RefreshToken;
use crate::support::rows::{self, Owner};

/// The owner's live session by family id (the PHP `FindSessionAction`).
#[derive(Debug, Clone, Copy, Default)]
pub struct FindSession;

impl FindSession {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The newest live row of the owner's family `family_id`; `None` for an id that isn't a UUID.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::UnsupportedOwnerKey`](crate::RefreshTokensError::UnsupportedOwnerKey),
    /// or a database failure.
    pub async fn execute(&self, owner: &ModelRef, family_id: &str) -> Result<Option<RefreshToken>> {
        let owner = Owner::of(owner)?;
        // Checked before the query: a strict engine rejects a malformed UUID literal.
        let Some(family_id) = rows::family_id(family_id) else {
            return Ok(None);
        };
        Ok(rows::owned(&owner)
            .filter(RefreshToken::for_family(family_id))
            .filter(RefreshToken::active())
            .latest(RefreshToken::created_at)
            .latest(RefreshToken::id)
            .first()
            .await?)
    }
}
