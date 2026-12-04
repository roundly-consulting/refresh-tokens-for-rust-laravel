//! The package's API as a contract, so a test can swap in
//! [`RefreshTokensFake`](crate::RefreshTokensFake).

use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::{
    DeviceData, IssueContext, LocationData, NewRefreshToken, RedemptionAttempt, RedemptionResult, RotationContext,
    RotationResult, Session,
};
use crate::enums::RevocationReason;
use crate::error::RefreshTokensError;
use crate::models::RefreshToken;

/// Everything the package offers an application (the PHP `RefreshTokens` facade). Most code goes
/// through [`refresh_tokens()`](crate::refresh_tokens) and its builders (`issue_for(&owner)`,
/// `sessions(&owner)`, `session(id)`) or the [`HasRefreshTokens`](crate::HasRefreshTokens)
/// trait, which all land here.
///
/// Owners are [`ModelRef`]s (a morph name and an integer key); the owner type must be registered
/// on the provider (`RefreshTokensServiceProvider::new().owner::<User>()`).
#[async_trait]
pub trait RefreshTokensApi: Send + Sync {
    /// Issues a token to `owner`: a new session, or the next token of `context.family_id`.
    ///
    /// # Errors
    ///
    /// See [`IssueRefreshToken::execute`](crate::actions::IssueRefreshToken::execute).
    async fn issue(&self, owner: &ModelRef, context: IssueContext) -> Result<NewRefreshToken, RefreshTokensError>;

    /// Redeems `plain` once (only among tokens of the morph name `owner_type`, when given):
    /// `None` for any failure.
    ///
    /// # Errors
    ///
    /// An invalid hash setting, or a database failure.
    async fn redeem(
        &self,
        plain: &str,
        owner_type: Option<&str>,
    ) -> Result<Option<RedemptionResult>, RefreshTokensError>;

    /// Redeems `plain` once, saying whether a failure was a benign late duplicate
    /// ([`RedemptionAttempt::Superseded`]).
    ///
    /// # Errors
    ///
    /// An invalid hash setting, or a database failure.
    async fn attempt(&self, plain: &str, owner_type: Option<&str>) -> Result<RedemptionAttempt, RefreshTokensError>;

    /// Redeems `plain` and issues its replacement into the same session: `None` when it can't be
    /// redeemed or its family ended around the rotation.
    ///
    /// # Errors
    ///
    /// An unsafe `ttl` or access reference (checked first), or a database failure.
    async fn rotate(&self, plain: &str, context: RotationContext)
    -> Result<Option<RotationResult>, RefreshTokensError>;

    /// Logs out the session `plain` belongs to: `true` when something was revoked.
    ///
    /// # Errors
    ///
    /// An invalid hash setting, or a database failure.
    async fn revoke(&self, plain: &str, reason: RevocationReason) -> Result<bool, RefreshTokensError>;

    /// The owner's live sessions, newest first.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn list_sessions(&self, owner: &ModelRef) -> Result<Vec<RefreshToken>, RefreshTokensError>;

    /// The owner's live session `family_id`.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn find_session(&self, owner: &ModelRef, family_id: &str)
    -> Result<Option<RefreshToken>, RefreshTokensError>;

    /// Ends the owner's session `family_id`: `true` when something was revoked.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn revoke_session_by_family(
        &self,
        owner: &ModelRef,
        family_id: &str,
        reason: RevocationReason,
    ) -> Result<bool, RefreshTokensError>;

    /// Ends every session of the owner but the one paired with `current_access_reference`;
    /// returns how many rows it ended.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn revoke_other_sessions(
        &self,
        owner: &ModelRef,
        current_access_reference: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError>;

    /// Ends every session of the owner but the family `keep_family_id`; returns how many rows it
    /// ended.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn revoke_all_sessions_except(
        &self,
        owner: &ModelRef,
        keep_family_id: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError>;

    /// Ends every session of the owner; returns how many rows it ended.
    ///
    /// # Errors
    ///
    /// A non-integer owner key, or a database failure.
    async fn revoke_all_sessions(&self, owner: &ModelRef, reason: RevocationReason) -> Result<u64, RefreshTokensError>;

    /// Records device (and location) details on a session row.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::SessionNotFound`], [`RefreshTokensError::InvalidDeviceType`], or a
    /// database failure.
    async fn enrich_session(
        &self,
        session: Session,
        device: DeviceData,
        location: Option<LocationData>,
    ) -> Result<(), RefreshTokensError>;

    /// Revokes one session row: `true` when this call revoked it.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::SessionNotFound`], or a database failure.
    async fn revoke_session(&self, session: Session, reason: RevocationReason) -> Result<bool, RefreshTokensError>;

    /// Force-deletes rows dead for more than `days` days (`REFRESH_TOKENS_PRUNE_AFTER` when
    /// `None`); returns how many.
    ///
    /// # Errors
    ///
    /// A window under one day, or a database failure.
    async fn prune(&self, days: Option<i64>) -> Result<u64, RefreshTokensError>;
}
