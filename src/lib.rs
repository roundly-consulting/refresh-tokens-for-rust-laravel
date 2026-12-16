//! Opaque, rotating refresh tokens and device sessions for Laravel Rust: hashed at rest, rotated
//! with an atomic compare-and-swap (two concurrent refreshes, one winner), and a whole session
//! revoked when a rotated token comes back. The twin of `refresh-tokens-for-laravel`, sharing its
//! table, digests and messages.
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`refresh_tokens()`], [`issue_for`], [`sessions`] and [`session`]: the facade stand-ins,
//!   resolving the [`RefreshTokensApi`] contract from the container (a test can swap in
//!   [`RefreshTokensFake`]);
//! - [`RefreshTokensManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! Owner models opt in with one line, [`HasRefreshTokens`], and are registered on the provider:
//!
//! ```ignore
//! Application::configure().with_providers(|providers| {
//!     providers.add(RefreshTokensServiceProvider::new().owner::<User>());
//! });
//!
//! impl HasRefreshTokens for User {}
//! impl SoftDeletable for User {} // or `const DELETED_AT` for a soft-deleted model
//!
//! let issued = user.issue_refresh_token(IssueContext::new().access_reference(&jti)).await?;
//! let rotated = refresh_tokens().await?.rotate(presented, RotationContext::new()).await?;
//! ```

pub mod actions;
mod commands;
mod config;
mod contract;
pub mod data;
mod enums;
mod error;
mod events;
mod fake;
mod handle;
mod keys;
mod manager;
mod models;
mod owners;
mod provider;
mod revoker;
pub mod schema;
mod support;
mod traits;

pub use config::{DeviceTypeCast, RefreshTokensConfig};
pub use contract::RefreshTokensApi;
pub use data::{
    DeviceData, IssueContext, LocationData, NewRefreshToken, PlainTextToken, RedemptionAttempt, RedemptionResult,
    RotationContext, RotationResult, Session,
};
pub use enums::{DeviceType, RedemptionFailure, RevocationReason};
/// The enum helpers (`label()`, `to_options()`) of [`DeviceType`], [`RedemptionFailure`] and
/// [`RevocationReason`].
pub use enums_for_rust_laravel::Helpers;
pub use error::{InvalidTokenConfiguration, InvalidTokenFamily, RefreshTokensError, Result};
pub use events::{RefreshTokenIssued, RefreshTokenRedeemed, RefreshTokenReuseDetected, SessionRevoked};
pub use fake::{Operation, RecordedOperation, RefreshTokensFake};
pub use handle::{OwnerSessions, PendingIssue, SessionHandle, issue_for, refresh_tokens, session, sessions};
pub use keys::{HostKey, host_key_type};
pub use manager::RefreshTokensManager;
pub use models::{AccessReference, RefreshToken, RefreshTokenFactory, TokenHash};
pub use provider::RefreshTokensServiceProvider;
pub use revoker::{AccessTokenRevoker, FakeAccessTokenRevoker, NullAccessTokenRevoker};
pub use traits::HasRefreshTokens;

/// For your own [`AccessTokenRevoker`].
pub use package_toolkit_for_rust_laravel::async_trait;
/// Token owners.
/// The host-model soft-delete hook every owner model implements (`impl SoftDeletable for User {}`).
pub use package_toolkit_for_rust_laravel::database::SoftDeletable;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
