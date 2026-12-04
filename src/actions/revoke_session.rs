use laravel::model::update;

use crate::data::Session;
use crate::enums::RevocationReason;
use crate::error::{RefreshTokensError, Result};
use crate::events::SessionRevoked;
use crate::models::RefreshToken;
use crate::revoker;
use crate::support::rows;

/// Revokes one session row (the PHP `RevokeSessionAction`): a conditional claim, then its access
/// token denied and [`SessionRevoked`] dispatched.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeSession;

impl RevokeSession {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Revokes `session` with `reason`: `true` when this call revoked it, `false` when it already
    /// was.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::SessionNotFound`] for a key that names no live row, or a database
    /// failure.
    pub async fn execute(&self, session: impl Into<Session>, reason: RevocationReason) -> Result<bool> {
        let session = match session.into() {
            Session::Row(row) => *row,
            Session::Id(id) => rows::by_id(id)
                .first()
                .await?
                .ok_or(RefreshTokensError::SessionNotFound(id))?,
        };

        let claimed = update!(rows::by_id(session.id).filter(RefreshToken::revoked_at.is_null()) {
            revoked_at: Some(laravel::now().timestamp()),
            revoked_reason: Some(reason),
        })
        .await?;
        if claimed == 0 {
            return Ok(false);
        }

        if let Some(reference) = &session.access_reference {
            revoker::revoke(reference.expose()).await?;
        }
        SessionRevoked {
            token_id: session.id,
            family_id: session.family_id,
            owner_type: session.owner_type,
            owner_id: session.owner_id,
            reason,
            access_reference: session.access_reference,
        }
        .dispatch()
        .await?;
        Ok(true)
    }
}
