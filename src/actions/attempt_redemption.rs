use laravel::model::update;
use laravel::time::Timestamp;

use crate::actions::RevokeTokenFamily;
use crate::config::RefreshTokensConfig;
use crate::data::{RedemptionAttempt, RedemptionResult};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::events::RefreshTokenRedeemed;
use crate::models::{RefreshToken, TokenHash};
use crate::owners;
use crate::support::hasher::TokenHasher;
use crate::support::{grace, rows};

/// Redeems a plaintext once, saying how it failed when it did (the PHP
/// `AttemptRedemptionAction`).
///
/// The claim is one conditional `UPDATE … WHERE revoked_at IS NULL`: of any number of
/// concurrent redemptions of one token exactly one changes the row, and only it wins. A rotated
/// token presented again outside `REFRESH_TOKENS_ROTATION_GRACE` is reuse: its whole lineage is
/// revoked. Inside the grace it is a benign late duplicate: `Superseded` while the session lives.
#[derive(Debug, Clone, Copy, Default)]
pub struct AttemptRedemption;

impl AttemptRedemption {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Redeems `plain`, only among tokens of `owner_type` (a morph name) when given.
    ///
    /// # Errors
    ///
    /// An invalid hash setting, or a database failure.
    pub async fn execute(&self, plain: &str, owner_type: Option<&str>) -> Result<RedemptionAttempt> {
        let config = RefreshTokensConfig::current();
        let digest = TokenHasher::new(&config).hash(plain)?;
        let lookup = rows::tokens().filter(RefreshToken::token_hash.eq(TokenHash::new(digest.as_str())));
        let lookup = match owner_type {
            Some(owner_type) => lookup.filter(RefreshToken::owner_type.eq(owner_type)),
            None => lookup,
        };
        // The digest is re-checked in constant time: a collation that pads or folds case must
        // never let a near-miss redeem.
        let Some(mut row) = lookup.first().await?.filter(|row| row.digest_matches(&digest)) else {
            return Ok(RedemptionAttempt::Refused);
        };

        let now = laravel::now().timestamp();

        // Not usable: either revoked (a reuse signal unless within grace) or merely expired (no
        // family revoke, just refused).
        if !(row.revoked_at.is_none() && row.expires_at > now) {
            let Some(revoked_at) = row.revoked_at else {
                return Ok(RedemptionAttempt::Refused);
            };
            if !grace::covers(revoked_at, now) {
                RevokeTokenFamily.execute(&row).await?;
                return Ok(RedemptionAttempt::Refused);
            }
            return benign(&row, now).await; // late duplicate
        }

        // The atomic claim: the `revoked_at IS NULL` predicate is the mutex the database
        // serialises.
        let claimed = update!(rows::by_id(row.id).filter(RefreshToken::revoked_at.is_null()) {
            revoked_at: Some(now),
            revoked_reason: Some(RevocationReason::Rotated),
        })
        .await?;

        if claimed == 0 {
            // A concurrent redemption already won the race.
            let fresh = rows::by_id(row.id).first().await?;
            if let Some(fresh) = fresh
                && fresh
                    .revoked_at
                    .is_some_and(|revoked_at| grace::covers(revoked_at, now))
            {
                return benign(&fresh, now).await; // single-flight retry
            }
            RevokeTokenFamily.execute(&row).await?;
            return Ok(RedemptionAttempt::Refused);
        }

        // The winner: reflect the claim on the in-memory row.
        row.revoked_at = Some(now);
        row.revoked_reason = Some(RevocationReason::Rotated);

        // Claimed, but the owner is gone (deleted after issue) or of a type the host never
        // registered: the token stays revoked, and there is no one to hand back.
        if !owners::owners().await?.exists(&row.owner_type, row.owner_id).await? {
            return Ok(RedemptionAttempt::Refused);
        }

        RefreshTokenRedeemed {
            token_id: row.id,
            family_id: row.family_id,
            owner_type: row.owner_type.clone(),
            owner_id: row.owner_id,
        }
        .dispatch()
        .await?;

        Ok(RedemptionAttempt::Redeemed(Box::new(RedemptionResult {
            owner: row.owner(),
            family_id: row.family_id,
            redeemed_token: row,
        })))
    }
}

/// A presentation inside the grace: `Superseded` only for a rotated token whose session lives.
async fn benign(row: &RefreshToken, now: Timestamp) -> Result<RedemptionAttempt> {
    if row.revoked_reason == Some(RevocationReason::Rotated) && family_lives(row, now).await? {
        Ok(RedemptionAttempt::Superseded)
    } else {
        Ok(RedemptionAttempt::Refused)
    }
}

/// Whether the lineage still holds a session: a live row, or a newest row a rotation claimed
/// moments ago whose replacement is still being inserted.
async fn family_lives(row: &RefreshToken, now: Timestamp) -> Result<bool> {
    let live = rows::lineage(row)
        .filter(RefreshToken::revoked_at.is_null())
        .filter(RefreshToken::expires_at.gt(now))
        .exists()
        .await?;
    if live {
        return Ok(true);
    }
    let newest = rows::lineage(row).latest(RefreshToken::id).first().await?;
    Ok(newest.is_some_and(|newest| {
        newest.revoked_reason == Some(RevocationReason::Rotated)
            && newest.expires_at > now
            && newest
                .revoked_at
                .is_some_and(|revoked_at| grace::covers(revoked_at, now))
    }))
}
