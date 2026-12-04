use laravel::db::{self, Builder, col};
use laravel::model::update;

use crate::enums::RevocationReason;
use crate::error::Result;
use crate::events::SessionRevoked;
use crate::models::RefreshToken;
use crate::revoker;
use crate::support::rows;

/// Which pending rows a seal leaves alone.
pub(crate) type Keep<'a> = &'a (dyn Fn(&RefreshToken) -> bool + Send + Sync);

/// Ends the sessions caught mid-rotation (the PHP `SealPendingRotationsAction`).
///
/// A rotation claims the presented row (`rotated`) and only then inserts its replacement. In
/// between, the claimed row is the family's newest and nothing in it is live, yet its access
/// token still works and a sweep of live rows doesn't see it. Every revoke seals such a row
/// first: relabelled with the revoke's reason, so the replacement's own post-insert recheck
/// finds its family ended, and its access token denied.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealPendingRotations;

impl SealPendingRotations {
    /// Seals the pending rotations within `scope` (rows `keep` matches are skipped); returns how
    /// many it sealed.
    pub(crate) async fn execute(
        &self,
        scope: Builder<RefreshToken>,
        reason: RevocationReason,
        keep: Option<Keep<'_>>,
    ) -> Result<u64> {
        // A rotated row no later row of its family follows: its replacement isn't inserted yet.
        let successor = db::table("refresh_tokens as successor")
            .filter(col("successor.family_id").eq(col("refresh_tokens.family_id")))
            .filter(col("successor.id").gt(col("refresh_tokens.id")));
        let pending = scope
            .filter(RefreshToken::revoked_reason.eq(RevocationReason::Rotated))
            .filter(RefreshToken::expires_at.gt(laravel::now().timestamp()))
            .filter(!db::exists(successor))
            .get()
            .await?;

        let mut sealed = 0;
        for row in pending {
            if keep.is_some_and(|keep| keep(&row)) {
                continue;
            }
            // Conditional, like every revoke: a concurrent seal or reuse verdict wins once.
            let claimed =
                update!(rows::by_id(row.id).filter(RefreshToken::revoked_reason.eq(RevocationReason::Rotated)) {
                    revoked_reason: Some(reason),
                })
                .await?;
            if claimed == 0 {
                continue;
            }
            sealed += 1;
            if let Some(reference) = &row.access_reference {
                revoker::revoke(reference.expose()).await?;
            }
            SessionRevoked {
                token_id: row.id,
                family_id: row.family_id,
                owner_type: row.owner_type,
                owner_id: row.owner_id,
                reason,
                access_reference: row.access_reference,
            }
            .dispatch()
            .await?;
        }
        Ok(sealed)
    }
}
