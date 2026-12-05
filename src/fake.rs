//! A recording, still-performing test double (the PHP `RefreshTokens::fake()`).

use std::sync::Mutex;

use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::config::RefreshTokensConfig;
use crate::contract::RefreshTokensApi;
use crate::data::{
    DeviceData, IssueContext, LocationData, NewRefreshToken, RedemptionAttempt, RedemptionResult, RotationContext,
    RotationResult, Session,
};
use crate::enums::{RedemptionFailure, RevocationReason};
use crate::error::RefreshTokensError;
use crate::manager::RefreshTokensManager;
use crate::models::{RefreshToken, TokenHash};
use crate::owners;
use crate::support::hasher::TokenHasher;
use crate::support::rows;

/// What a recorded call did (the PHP `RecordedOperation::ISSUE` … constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// An issue.
    Issue,
    /// A redeem or an attempt.
    Redeem,
    /// A rotation.
    Rotate,
    /// Any revoke: by plaintext, by family, others, all-except, all, or one row.
    Revoke,
    /// An enrich.
    Enrich,
    /// A prune.
    Prune,
}

/// One recorded call (the PHP `RecordedOperation`).
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedOperation {
    /// What it did.
    pub operation: Operation,
    /// Whose tokens it touched, when known (and the owner still exists).
    pub owner: Option<ModelRef>,
    /// The revoke reason.
    pub reason: Option<RevocationReason>,
    /// The issue context.
    pub context: Option<IssueContext>,
    /// How many rows it issued, redeemed, rotated, revoked, enriched or pruned.
    pub count: u64,
    /// How an attempt failed ([`RedemptionFailure::None`] when it didn't).
    pub failure: Option<RedemptionFailure>,
}

impl RecordedOperation {
    fn new(operation: Operation, owner: Option<ModelRef>, count: u64) -> Self {
        Self {
            operation,
            owner,
            reason: None,
            context: None,
            count,
            failure: None,
        }
    }

    /// Whether `owner` made it.
    pub fn is_owned_by(&self, owner: &ModelRef) -> bool {
        self.owner.as_ref() == Some(owner)
    }
}

/// The package's API for host tests: every call still runs against the database, so the real
/// guarantees hold, and is recorded once it completes for the `assert_*` helpers, which panic
/// with the PHP twin's messages.
///
/// ```ignore
/// let fake = Arc::new(RefreshTokensFake::new());
/// app.swap_as(fake.clone() as Arc<dyn RefreshTokensApi>);
/// // … run the code under test …
/// fake.assert_rotated(Some(&ModelRef::of(&user)));
/// ```
#[derive(Debug, Default)]
pub struct RefreshTokensFake {
    manager: RefreshTokensManager,
    recorded: Mutex<Vec<RecordedOperation>>,
}

impl RefreshTokensFake {
    /// An empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every recorded call, in order.
    pub fn recorded(&self) -> Vec<RecordedOperation> {
        self.recorded.lock().map_or_default(|recorded| recorded.clone())
    }

    fn record(&self, operation: RecordedOperation) {
        if let Ok(mut recorded) = self.recorded.lock() {
            recorded.push(operation);
        }
    }

    fn record_revoke(&self, owner: Option<ModelRef>, reason: RevocationReason, count: u64) {
        self.record(RecordedOperation {
            reason: Some(reason),
            ..RecordedOperation::new(Operation::Revoke, owner, count)
        });
    }

    fn matching(&self, operation: Operation, owner: Option<&ModelRef>) -> Vec<RecordedOperation> {
        self.recorded()
            .into_iter()
            .filter(|recorded| recorded.operation == operation && owner.is_none_or(|owner| recorded.is_owned_by(owner)))
            .collect()
    }

    fn superseded(&self) -> usize {
        self.matching(Operation::Redeem, None)
            .iter()
            .filter(|recorded| recorded.failure == Some(RedemptionFailure::Superseded))
            .count()
    }

    #[track_caller]
    fn assert_none(&self, operation: Operation, verb: &str) {
        let count = self.matching(operation, None).len();
        assert!(
            count == 0,
            "Expected nothing to be {verb}, but {count} call(s) were recorded."
        );
    }

    /// Panics unless a token was issued (to `owner`, and with a context `matches` accepts, when
    /// given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_issued(&self, owner: Option<&ModelRef>, matches: Option<&dyn Fn(&IssueContext) -> bool>) {
        let found = self
            .matching(Operation::Issue, owner)
            .iter()
            .any(|recorded| matches.is_none_or(|matches| recorded.context.as_ref().is_some_and(matches)));
        assert!(
            found,
            "Expected a matching refresh token to be issued{}, but none was.",
            for_whom(owner)
        );
    }

    /// Panics when anything was issued.
    ///
    /// # Panics
    ///
    /// When something was.
    #[track_caller]
    pub fn assert_nothing_issued(&self) {
        self.assert_none(Operation::Issue, "issued");
    }

    /// Panics unless a token was redeemed (by `owner`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_redeemed(&self, owner: Option<&ModelRef>) {
        assert!(
            !self.matching(Operation::Redeem, owner).is_empty(),
            "Expected a refresh token to be redeemed{}, but none was.",
            for_whom(owner)
        );
    }

    /// Panics when a redeem or attempt was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_redeemed(&self) {
        self.assert_none(Operation::Redeem, "redeemed");
    }

    /// Panics unless an attempt found a token superseded.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_superseded(&self) {
        assert!(
            self.superseded() > 0,
            "Expected a refresh token to be found superseded, but none was."
        );
    }

    /// Panics when an attempt found a token superseded.
    ///
    /// # Panics
    ///
    /// When one did.
    #[track_caller]
    pub fn assert_nothing_superseded(&self) {
        let count = self.superseded();
        assert!(
            count == 0,
            "Expected no refresh token to be found superseded, but {count} were."
        );
    }

    /// Panics unless a token was rotated (for `owner`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_rotated(&self, owner: Option<&ModelRef>) {
        assert!(
            !self.matching(Operation::Rotate, owner).is_empty(),
            "Expected a refresh token to be rotated{}, but none was.",
            for_whom(owner)
        );
    }

    /// Panics when a rotation was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_rotated(&self) {
        self.assert_none(Operation::Rotate, "rotated");
    }

    /// Panics unless a revoke was recorded (for `owner` and with `reason`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_revoked(&self, owner: Option<&ModelRef>, reason: Option<RevocationReason>) {
        let found = self
            .matching(Operation::Revoke, owner)
            .iter()
            .any(|recorded| reason.is_none_or(|reason| recorded.reason == Some(reason)));
        let with = reason.map_or_else(String::new, |reason| format!(" with reason [{}]", reason.as_str()));
        assert!(
            found,
            "Expected a revoke{}{with}, but none was recorded.",
            for_whom(owner)
        );
    }

    /// Panics when a revoke was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_revoked(&self) {
        self.assert_none(Operation::Revoke, "revoked");
    }

    /// Panics unless a session was enriched (one of `owner`'s, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_enriched(&self, owner: Option<&ModelRef>) {
        assert!(
            !self.matching(Operation::Enrich, owner).is_empty(),
            "Expected a session to be enriched{}, but none was.",
            for_whom(owner)
        );
    }

    /// Panics when an enrich was recorded.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_enriched(&self) {
        self.assert_none(Operation::Enrich, "enriched");
    }

    /// Panics unless prune ran.
    ///
    /// # Panics
    ///
    /// When it never did.
    #[track_caller]
    pub fn assert_pruned(&self) {
        assert!(
            !self.matching(Operation::Prune, None).is_empty(),
            "Expected refresh tokens to be pruned, but prune() was never called."
        );
    }

    /// Panics when prune ran.
    ///
    /// # Panics
    ///
    /// When it did.
    #[track_caller]
    pub fn assert_nothing_pruned(&self) {
        self.assert_none(Operation::Prune, "pruned");
    }
}

fn for_whom(owner: Option<&ModelRef>) -> String {
    owner.map_or_else(String::new, |owner| format!(" for [{}#{}]", owner.kind, owner.id))
}

/// The owner of `row`, when it still exists (PHP resolves it through `morphTo`).
async fn existing_owner(row: Option<RefreshToken>) -> Result<Option<ModelRef>, RefreshTokensError> {
    let Some(row) = row else {
        return Ok(None);
    };
    let exists = owners::owners().await?.exists(&row.owner_type, row.owner_id).await?;
    Ok(exists.then(|| row.owner()))
}

#[async_trait]
impl RefreshTokensApi for RefreshTokensFake {
    async fn issue(&self, owner: &ModelRef, context: IssueContext) -> Result<NewRefreshToken, RefreshTokensError> {
        let issued = self.manager.issue(owner, context.clone()).await?;
        self.record(RecordedOperation {
            context: Some(context),
            ..RecordedOperation::new(Operation::Issue, Some(owner.clone()), 1)
        });
        Ok(issued)
    }

    async fn redeem(
        &self,
        plain: &str,
        owner_type: Option<&str>,
    ) -> Result<Option<RedemptionResult>, RefreshTokensError> {
        let result = self.manager.redeem(plain, owner_type).await?;
        self.record(RecordedOperation::new(
            Operation::Redeem,
            result.as_ref().map(|result| result.owner.clone()),
            u64::from(result.is_some()),
        ));
        Ok(result)
    }

    async fn attempt(&self, plain: &str, owner_type: Option<&str>) -> Result<RedemptionAttempt, RefreshTokensError> {
        let attempt = self.manager.attempt(plain, owner_type).await?;
        self.record(RecordedOperation {
            failure: Some(attempt.failure()),
            ..RecordedOperation::new(
                Operation::Redeem,
                attempt.result().map(|result| result.owner.clone()),
                u64::from(attempt.succeeded()),
            )
        });
        Ok(attempt)
    }

    async fn rotate(
        &self,
        plain: &str,
        context: RotationContext,
    ) -> Result<Option<RotationResult>, RefreshTokensError> {
        let result = self.manager.rotate(plain, context).await?;
        self.record(RecordedOperation::new(
            Operation::Rotate,
            result.as_ref().map(|result| result.owner.clone()),
            u64::from(result.is_some()),
        ));
        Ok(result)
    }

    async fn revoke(&self, plain: &str, reason: RevocationReason) -> Result<bool, RefreshTokensError> {
        let digest = TokenHasher::new(&RefreshTokensConfig::current()).hash(plain)?;
        let row = rows::tokens()
            .filter(RefreshToken::token_hash.eq(TokenHash::new(digest.as_str())))
            .first()
            .await?;
        let owner = existing_owner(row).await?;
        let revoked = self.manager.revoke(plain, reason).await?;
        self.record_revoke(owner, reason, u64::from(revoked));
        Ok(revoked)
    }

    async fn list_sessions(&self, owner: &ModelRef) -> Result<Vec<RefreshToken>, RefreshTokensError> {
        self.manager.list_sessions(owner).await
    }

    async fn find_session(
        &self,
        owner: &ModelRef,
        family_id: &str,
    ) -> Result<Option<RefreshToken>, RefreshTokensError> {
        self.manager.find_session(owner, family_id).await
    }

    async fn revoke_session_by_family(
        &self,
        owner: &ModelRef,
        family_id: &str,
        reason: RevocationReason,
    ) -> Result<bool, RefreshTokensError> {
        let revoked = self.manager.revoke_session_by_family(owner, family_id, reason).await?;
        self.record_revoke(Some(owner.clone()), reason, u64::from(revoked));
        Ok(revoked)
    }

    async fn revoke_other_sessions(
        &self,
        owner: &ModelRef,
        current_access_reference: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError> {
        let revoked = self
            .manager
            .revoke_other_sessions(owner, current_access_reference, reason)
            .await?;
        self.record_revoke(Some(owner.clone()), reason, revoked);
        Ok(revoked)
    }

    async fn revoke_all_sessions_except(
        &self,
        owner: &ModelRef,
        keep_family_id: Option<&str>,
        reason: RevocationReason,
    ) -> Result<u64, RefreshTokensError> {
        let revoked = self
            .manager
            .revoke_all_sessions_except(owner, keep_family_id, reason)
            .await?;
        self.record_revoke(Some(owner.clone()), reason, revoked);
        Ok(revoked)
    }

    async fn revoke_all_sessions(&self, owner: &ModelRef, reason: RevocationReason) -> Result<u64, RefreshTokensError> {
        let revoked = self.manager.revoke_all_sessions(owner, reason).await?;
        self.record_revoke(Some(owner.clone()), reason, revoked);
        Ok(revoked)
    }

    async fn enrich_session(
        &self,
        session: Session,
        device: DeviceData,
        location: Option<LocationData>,
    ) -> Result<(), RefreshTokensError> {
        let row = session_row(&session).await?;
        self.manager.enrich_session(session, device, location).await?;
        let owner = existing_owner(row).await?;
        self.record(RecordedOperation::new(Operation::Enrich, owner, 1));
        Ok(())
    }

    async fn revoke_session(&self, session: Session, reason: RevocationReason) -> Result<bool, RefreshTokensError> {
        let row = session_row(&session).await?;
        let revoked = self.manager.revoke_session(session, reason).await?;
        let owner = existing_owner(row).await?;
        self.record_revoke(owner, reason, u64::from(revoked));
        Ok(revoked)
    }

    async fn prune(&self, days: Option<i64>) -> Result<u64, RefreshTokensError> {
        let pruned = self.manager.prune(days).await?;
        self.record(RecordedOperation::new(Operation::Prune, None, pruned));
        Ok(pruned)
    }
}

async fn session_row(session: &Session) -> Result<Option<RefreshToken>, RefreshTokensError> {
    Ok(match session {
        Session::Row(row) => Some((**row).clone()),
        Session::Id(id) => rows::by_id(*id).first().await?,
    })
}
