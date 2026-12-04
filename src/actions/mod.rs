//! The use cases, one struct each, with the PHP twin's statements in the PHP twin's order.
//!
//! Every guarantee is a single conditional `UPDATE` whose affected-row count decides the one
//! winner (`… WHERE revoked_at IS NULL`, `… WHERE revoked_reason = 'rotated'`): no transaction
//! and no lock, so it holds on SQLite, PostgreSQL and MySQL alike, and inside a host transaction.

mod attempt_redemption;
mod enrich_session;
mod find_session;
mod issue_refresh_token;
mod list_sessions;
mod prune_refresh_tokens;
mod redeem_refresh_token;
mod revoke_all_sessions;
mod revoke_all_sessions_except;
mod revoke_other_sessions;
mod revoke_refresh_token;
mod revoke_session;
mod revoke_session_by_family;
mod revoke_token_family;
mod rotate_refresh_token;
mod seal_pending_rotations;

pub use attempt_redemption::AttemptRedemption;
pub use enrich_session::EnrichSession;
pub use find_session::FindSession;
pub use issue_refresh_token::IssueRefreshToken;
pub use list_sessions::ListSessions;
pub use prune_refresh_tokens::PruneRefreshTokens;
pub use redeem_refresh_token::RedeemRefreshToken;
pub use revoke_all_sessions::RevokeAllSessions;
pub use revoke_all_sessions_except::RevokeAllSessionsExcept;
pub use revoke_other_sessions::RevokeOtherSessions;
pub use revoke_refresh_token::RevokeRefreshToken;
pub use revoke_session::RevokeSession;
pub use revoke_session_by_family::RevokeSessionByFamily;
pub(crate) use revoke_token_family::RevokeTokenFamily;
pub use rotate_refresh_token::RotateRefreshToken;
pub(crate) use seal_pending_rotations::SealPendingRotations;
