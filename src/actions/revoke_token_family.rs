use crate::actions::SealPendingRotations;
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::events::RefreshTokenReuseDetected;
use crate::models::RefreshToken;
use crate::revoker;
use crate::support::rows;
use laravel::model::update;

/// The theft response (the PHP `RevokeTokenFamilyAction`): a rotated token came back outside the
/// grace, so every live row of its lineage is revoked as `reuse_detected` and their access
/// tokens denied.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RevokeTokenFamily;

impl RevokeTokenFamily {
    /// Kills `token`'s lineage; returns how many rows it revoked or sealed.
    pub(crate) async fn execute(&self, token: &RefreshToken) -> Result<u64> {
        let now = laravel::now().timestamp();

        // A family caught mid-rotation has no live row: its newest row is claimed by a refresh
        // whose replacement isn't inserted yet. That row still holds the session (its access
        // token is live), so it is sealed as reuse, like any revoke seals it.
        let mut revoked = SealPendingRotations
            .execute(rows::lineage(token), RevocationReason::ReuseDetected, None)
            .await?;

        // The verdict goes on the family BEFORE the scan looks. A replacement inserted before the
        // scan is swept by it; one inserted after sees the flag in its own dead-family check.
        update!(rows::by_id(token.id).filter(RefreshToken::revoked_reason.eq(RevocationReason::Rotated)) {
            revoked_reason: Some(RevocationReason::ReuseDetected),
        })
        .await?;

        // Re-scan until a pass revokes nothing: a replacement issued into the family after an
        // earlier snapshot becomes visible on the next pass, so no fresh token survives the kill.
        loop {
            let members = rows::lineage(token)
                .filter(RefreshToken::revoked_at.is_null())
                .get()
                .await?;
            let mut revoked_this_pass = 0;
            for member in members {
                let claimed = update!(rows::by_id(member.id).filter(RefreshToken::revoked_at.is_null()) {
                    revoked_at: Some(now),
                    revoked_reason: Some(RevocationReason::ReuseDetected),
                })
                .await?;
                if claimed == 0 {
                    continue;
                }
                revoked_this_pass += 1;
                revoked += 1;
                if let Some(reference) = &member.access_reference {
                    revoker::revoke(reference.expose()).await?;
                }
            }
            if revoked_this_pass == 0 {
                break;
            }
        }

        // Only signal a real transition: re-presenting a token of an already-dead family ends
        // nothing, so it must not spam host alerting with empty reuse events.
        if revoked > 0 {
            RefreshTokenReuseDetected {
                family_id: token.family_id,
                owner_type: token.owner_type.clone(),
                owner_id: token.owner_id,
                revoked_count: revoked,
            }
            .dispatch()
            .await?;
        }
        Ok(revoked)
    }
}
