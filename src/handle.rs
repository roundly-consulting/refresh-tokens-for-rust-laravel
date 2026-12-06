//! The facade stand-in and its builders: everything resolves the [`RefreshTokensApi`] contract
//! from the container, so a swapped-in [`RefreshTokensFake`](crate::RefreshTokensFake) sees
//! every call.

use std::sync::Arc;

use laravel::http::Request;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, Value};

use crate::contract::RefreshTokensApi;
use crate::data::{DeviceData, IssueContext, LocationData, NewRefreshToken, Session};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::models::{AccessReference, RefreshToken};

/// The application's refresh-tokens API (the PHP `RefreshTokens` facade): the manager, or the
/// fake a test swapped in.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside an
/// application, or when the provider isn't registered.
pub async fn refresh_tokens() -> Result<Arc<dyn RefreshTokensApi>> {
    Ok(Arc::from(
        package_toolkit_for_rust_laravel::app::resolve::<dyn RefreshTokensApi>().await?,
    ))
}

/// An issue under construction for `owner` (the PHP `RefreshTokens::for($owner)`).
///
/// ```no_run
/// # use laravel::http::Request;
/// # use package_toolkit_for_rust_laravel::reference::ModelRef;
/// use refresh_tokens_for_rust_laravel::issue_for;
///
/// # async fn login(owner: &ModelRef, request: &Request, jti: &str) -> refresh_tokens_for_rust_laravel::Result<()> {
/// let issued = issue_for(owner)
///     .from_request(request)
///     .linked_to(Some(jti))
///     .issue()
///     .await?;
/// # let _ = issued;
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn issue_for(owner: &ModelRef) -> PendingIssue {
    PendingIssue::new(owner.clone())
}

/// The owner's sessions (the PHP `RefreshTokens::sessions($owner)`).
#[must_use]
pub fn sessions(owner: &ModelRef) -> OwnerSessions {
    OwnerSessions { owner: owner.clone() }
}

/// One session row (the PHP `RefreshTokens::session($session)`): its key or the row.
#[must_use]
pub fn session(session: impl Into<Session>) -> SessionHandle {
    SessionHandle {
        session: session.into(),
    }
}

/// An issue under construction (the PHP `PendingIssue`).
#[derive(Debug, Clone)]
pub struct PendingIssue {
    owner: ModelRef,
    context: IssueContext,
}

impl PendingIssue {
    /// An issue for `owner` with an empty context.
    pub fn new(owner: ModelRef) -> Self {
        Self {
            owner,
            context: IssueContext::new(),
        }
    }

    /// The client's IP address and user agent, from `request`.
    #[must_use]
    pub fn from_request(mut self, request: &Request) -> Self {
        self.context.ip_address = Some(request.ip().to_string());
        self.context.user_agent = request.header("user-agent").map(str::to_owned);
        self
    }

    /// The client's IP address.
    #[must_use]
    pub fn with_ip(mut self, ip: Option<String>) -> Self {
        self.context.ip_address = ip;
        self
    }

    /// The client's user agent.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.context.user_agent = user_agent;
        self
    }

    /// The paired access token's reference.
    #[must_use]
    pub fn linked_to(mut self, access_reference: Option<&str>) -> Self {
        self.context.access_reference = access_reference.map(AccessReference::new);
        self
    }

    /// Continues the family `family_id`.
    #[must_use]
    pub fn in_family(mut self, family_id: Option<&str>) -> Self {
        self.context.family_id = family_id.map(str::to_owned);
        self
    }

    /// Roots a new family under `uuid`.
    #[must_use]
    pub fn starting_family(mut self, uuid: &str) -> Self {
        self.context.new_family_id = Some(uuid.to_owned());
        self
    }

    /// The sliding lifetime in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: i64) -> Self {
        self.context.ttl = Some(seconds);
        self
    }

    /// The absolute session cap in seconds (`0` uncapped).
    #[must_use]
    pub fn absolute_ttl(mut self, seconds: i64) -> Self {
        self.context.absolute_ttl = Some(seconds);
        self
    }

    /// Host session metadata.
    #[must_use]
    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.context.meta = Some(meta);
        self
    }

    /// The context built so far.
    pub fn context(&self) -> &IssueContext {
        &self.context
    }

    /// Issues the token.
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::issue`].
    pub async fn issue(self) -> Result<NewRefreshToken> {
        refresh_tokens().await?.issue(&self.owner, self.context).await
    }
}

/// An owner's sessions (the PHP `OwnerSessions`).
#[derive(Debug, Clone)]
pub struct OwnerSessions {
    owner: ModelRef,
}

impl OwnerSessions {
    /// The owner.
    pub fn owner(&self) -> &ModelRef {
        &self.owner
    }

    /// The live sessions, newest first.
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::list_sessions`].
    pub async fn all(&self) -> Result<Vec<RefreshToken>> {
        refresh_tokens().await?.list_sessions(&self.owner).await
    }

    /// The live session `family_id`.
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::find_session`].
    pub async fn find(&self, family_id: &str) -> Result<Option<RefreshToken>> {
        refresh_tokens().await?.find_session(&self.owner, family_id).await
    }

    /// Ends the session `family_id` (PHP's default reason: [`RevocationReason::Logout`]).
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::revoke_session_by_family`].
    pub async fn revoke(&self, family_id: &str, reason: RevocationReason) -> Result<bool> {
        refresh_tokens()
            .await?
            .revoke_session_by_family(&self.owner, family_id, reason)
            .await
    }

    /// Ends every session but the one paired with `current_access_reference` (PHP's default
    /// reason: [`RevocationReason::LogoutAll`]).
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::revoke_other_sessions`].
    pub async fn revoke_others(&self, current_access_reference: Option<&str>, reason: RevocationReason) -> Result<u64> {
        refresh_tokens()
            .await?
            .revoke_other_sessions(&self.owner, current_access_reference, reason)
            .await
    }

    /// Ends every session but the family `keep_family_id` (PHP's default reason:
    /// [`RevocationReason::LogoutAll`]).
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::revoke_all_sessions_except`].
    pub async fn revoke_all_except(&self, keep_family_id: Option<&str>, reason: RevocationReason) -> Result<u64> {
        refresh_tokens()
            .await?
            .revoke_all_sessions_except(&self.owner, keep_family_id, reason)
            .await
    }

    /// Ends every session (PHP's default reason: [`RevocationReason::LogoutAll`]).
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::revoke_all_sessions`].
    pub async fn revoke_all(&self, reason: RevocationReason) -> Result<u64> {
        refresh_tokens().await?.revoke_all_sessions(&self.owner, reason).await
    }
}

/// One session row (the PHP `SessionHandle`).
#[derive(Debug, Clone)]
pub struct SessionHandle {
    session: Session,
}

impl SessionHandle {
    /// Records device (and location) details on the row.
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::enrich_session`].
    pub async fn enrich(&self, device: DeviceData, location: Option<LocationData>) -> Result<()> {
        refresh_tokens()
            .await?
            .enrich_session(self.session.clone(), device, location)
            .await
    }

    /// Revokes the row (PHP's default reason: [`RevocationReason::Manual`]).
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::revoke_session`].
    pub async fn revoke(&self, reason: RevocationReason) -> Result<bool> {
        refresh_tokens()
            .await?
            .revoke_session(self.session.clone(), reason)
            .await
    }
}
