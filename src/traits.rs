//! The host-model trait (the PHP `HasRefreshTokens`): one line, `impl HasRefreshTokens for User {}`,
//! plus `.owner::<User>()` on the provider. Every write goes through
//! [`refresh_tokens()`](crate::refresh_tokens), so a fake records calls made here too.

use std::future::Future;

use laravel::db::Builder;
use package_toolkit_for_rust_laravel::database::SoftDeletable;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::{IssueContext, NewRefreshToken};
use crate::enums::RevocationReason;
use crate::error::Result;
use crate::handle::{refresh_tokens, sessions};
use crate::keys::HostKey;
use crate::models::RefreshToken;
use crate::support::rows;

/// A model that owns refresh tokens. Its key is the build's [`HostKey`] (`owner_id`): an integer,
/// or a UUID / ULID with the `uuid-keys` / `ulid-keys` feature.
///
/// It is also [`SoftDeletable`](crate::SoftDeletable) (the toolkit's host-model soft-delete hook):
/// `impl SoftDeletable for User {}`, or with `const DELETED_AT: Option<&'static str> =
/// Some("deleted_at");` for a soft-deleted model, whose trashed owners can't redeem, as PHP's
/// `morphTo` doesn't resolve one.
pub trait HasRefreshTokens: SoftDeletable<Key = HostKey> + Send + Sync + 'static {
    /// This model's reference (its morph name and key).
    fn refresh_token_owner(&self) -> ModelRef {
        ModelRef::new(Self::META.morph, *Self::META.key.get(self))
    }

    /// Every live token row of this model (the PHP `refreshTokens()` relation).
    fn refresh_tokens(&self) -> Builder<RefreshToken> {
        rows::tokens().filter(RefreshToken::owned_by(Self::META.morph, *Self::META.key.get(self)))
    }

    /// The redeemable rows: this model's sessions (the PHP `sessions()` relation, renamed because
    /// a host model often has its own `sessions`).
    fn active_sessions(&self) -> Builder<RefreshToken> {
        self.refresh_tokens().filter(RefreshToken::active())
    }

    /// Issues a token to this model.
    ///
    /// # Errors
    ///
    /// As [`RefreshTokensApi::issue`](crate::RefreshTokensApi::issue).
    fn issue_refresh_token(&self, context: IssueContext) -> impl Future<Output = Result<NewRefreshToken>> + Send {
        let owner = self.refresh_token_owner();
        async move { refresh_tokens().await?.issue(&owner, context).await }
    }

    /// This model's live session `family_id`.
    ///
    /// # Errors
    ///
    /// A database failure.
    fn find_session(&self, family_id: &str) -> impl Future<Output = Result<Option<RefreshToken>>> + Send {
        let handle = sessions(&self.refresh_token_owner());
        let family_id = family_id.to_owned();
        async move { handle.find(&family_id).await }
    }

    /// Ends this model's session `family_id` (PHP's default reason: `Logout`).
    ///
    /// # Errors
    ///
    /// A database failure.
    fn revoke_session(&self, family_id: &str, reason: RevocationReason) -> impl Future<Output = Result<bool>> + Send {
        let handle = sessions(&self.refresh_token_owner());
        let family_id = family_id.to_owned();
        async move { handle.revoke(&family_id, reason).await }
    }

    /// Ends every session of this model (PHP's default reason: `LogoutAll`).
    ///
    /// # Errors
    ///
    /// A database failure.
    fn revoke_all_sessions(&self, reason: RevocationReason) -> impl Future<Output = Result<u64>> + Send {
        let handle = sessions(&self.refresh_token_owner());
        async move { handle.revoke_all(reason).await }
    }

    /// Ends every session of this model but the one paired with `current_access_reference`
    /// (reason `LogoutAll`).
    ///
    /// # Errors
    ///
    /// A database failure.
    fn revoke_other_sessions(
        &self,
        current_access_reference: Option<&str>,
    ) -> impl Future<Output = Result<u64>> + Send {
        let handle = sessions(&self.refresh_token_owner());
        let current = current_access_reference.map(str::to_owned);
        async move {
            handle
                .revoke_others(current.as_deref(), RevocationReason::LogoutAll)
                .await
        }
    }
}
