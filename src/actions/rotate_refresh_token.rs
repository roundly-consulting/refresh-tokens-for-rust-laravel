use crate::actions::{IssueRefreshToken, RedeemRefreshToken};
use crate::config::RefreshTokensConfig;
use crate::data::{IssueContext, RotationContext, RotationResult};
use crate::error::{RefreshTokensError, Result};
use crate::models::AccessReference;
use crate::support::guard;

/// Redeems a token and issues its replacement into the same session (the PHP
/// `RotateRefreshTokenAction`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RotateRefreshToken {
    redeem: RedeemRefreshToken,
    issue: IssueRefreshToken,
}

impl RotateRefreshToken {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// Rotates `plain`: the replacement, or `None` when the token can't be redeemed or its
    /// family ended around the rotation.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::InvalidTokenConfiguration`] for an unsafe `ttl` or access reference
    /// (checked before the redeem, so the presented token stays usable), or a database failure.
    pub async fn execute(&self, plain: &str, context: RotationContext) -> Result<Option<RotationResult>> {
        // The redeem's claim is never rolled back, so everything the issue would refuse without a
        // query is refused first: the presented token stays usable.
        guard::assert_can_issue(
            &RefreshTokensConfig::current(),
            context.ttl,
            None,
            context.access_reference.as_ref().map(AccessReference::expose),
            context.ip_address.as_deref(),
        )?;

        let Some(result) = self.redeem.execute(plain, context.owner_type.as_deref()).await? else {
            return Ok(None);
        };

        let issue = IssueContext {
            ip_address: context.ip_address,
            user_agent: context.user_agent,
            access_reference: context.access_reference,
            family_id: Some(result.family_id.hyphenated().to_string()),
            new_family_id: None,
            ttl: context.ttl,
            absolute_ttl: None,
            meta: context.meta,
        };
        let replacement = match self.issue.execute(&result.owner, issue).await {
            Ok(replacement) => replacement,
            // Reuse detection or a revoke ended the family between the redeem and the issue: the
            // redeemed token is spent and there is no live lineage to extend.
            Err(RefreshTokensError::InvalidTokenFamily(_)) => return Ok(None),
            Err(error) => return Err(error),
        };

        // The replacement was born into a family reuse detection or a revoke ended around the
        // insert: it is already revoked, so there is no live session to hand back.
        if replacement.token.revoked_at.is_some() {
            return Ok(None);
        }

        Ok(Some(RotationResult {
            owner: result.owner,
            new_refresh_token: replacement,
            redeemed_family_id: result.family_id,
        }))
    }
}
