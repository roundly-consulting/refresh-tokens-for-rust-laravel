//! The contract's implementation: thin methods that each run one action.

use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::actions::{
    AttemptRedemption, EnrichSession, FindSession, IssueRefreshToken, ListSessions, PruneRefreshTokens,
    RedeemRefreshToken, RevokeAllSessions, RevokeAllSessionsExcept, RevokeOtherSessions, RevokeRefreshToken,
    RevokeSession, RevokeSessionByFamily, RotateRefreshToken,
};
use crate::contract::RefreshTokensApi;
use crate::data::{
    DeviceData, IssueContext, LocationData, NewRefreshToken, RedemptionAttempt, RedemptionResult, RotationContext,
    RotationResult, Session,
};
use crate::enums::RevocationReason;
use crate::error::RefreshTokensError;
use crate::models::RefreshToken;

/// The package's API (the PHP `RefreshTokensManager`), for dependency injection.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefreshTokensManager;

#[async_trait]
impl RefreshTokensApi for RefreshTokensManager {
    async fn issue(&self, owner: &ModelRef, context: IssueContext) -> Result<NewRefreshToken, RefreshTokensError> {
        IssueRefreshToken::new().execute(owner, context).await
    }

    async fn redeem(
        &self,
        plain: &str,
        owner_type: Option<&str>,
    ) -> Result<Option<RedemptionResult>, RefreshTokensError> {
        RedeemRefreshToken::new().execute(plain, owner_type).await
    }

    async fn attempt(&self, plain: &str, owner_type: Option<&str>) -> Result<RedemptionAttempt, RefreshTokensError> {
        AttemptRedemption::new().execute(plain, owner_type).await
    }

    async fn rotate(
        &self,
        plain: &str,
        context: RotationContext,
    ) -> Result<Option<RotationResult>, RefreshTokensError> {
        RotateRefreshToken::new().execute(plain, context).await
    }

    async fn revoke(&self, plain: &str, reason: RevocationReason) -> Result<bool, RefreshTokensError> {
        RevokeRefreshToken::new().execute(plain, reason).await
    }

    async fn list_sessions(&self, owner: &ModelRef) -> Result<Vec<RefreshToken>, RefreshTokensError> {
        ListSessions::new().execute(owner).await
    }

    async fn find_session(
        &self,
        owner: &ModelRef,
        family_id: &str,
    ) -> Result<Option<RefreshToken>, RefreshTokensError> {
        FindSession::new().execute(owner, family_id).await
    }

    async fn revoke_session_by_family(
        &self,
        owner: &ModelRef,
        family_id: &str,
        reason: RevocationReason,
    ) -> Result<bool, RefreshTokensError> {
        RevokeSessionByFamily::new().execute(owner, family_id, reason).await
    }

    async fn revoke_other_sessions(
        &self,
        owner: &ModelRef,
        current_access_reference: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError> {
        RevokeOtherSessions::new()
            .execute(owner, current_access_reference, reason)
            .await
    }

    async fn revoke_all_sessions_except(
        &self,
        owner: &ModelRef,
        keep_family_id: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError> {
        RevokeAllSessionsExcept::new()
            .execute(owner, keep_family_id, reason)
            .await
    }

    async fn revoke_all_sessions(&self, owner: &ModelRef, reason: RevocationReason) -> Result<u64, RefreshTokensError> {
        RevokeAllSessions::new().execute(owner, reason).await
    }

    async fn enrich_session(
        &self,
        session: Session,
        device: DeviceData,
        location: Option<LocationData>,
    ) -> Result<(), RefreshTokensError> {
        EnrichSession::new().execute(session, device, location).await
    }

    async fn revoke_session(&self, session: Session, reason: RevocationReason) -> Result<bool, RefreshTokensError> {
        RevokeSession::new().execute(session, reason).await
    }

    async fn prune(&self, days: Option<i64>) -> Result<u64, RefreshTokensError> {
        PruneRefreshTokens::new().execute(days).await
    }
}
