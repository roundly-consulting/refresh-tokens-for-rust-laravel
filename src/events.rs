//! The package's events, with the PHP twin's names and fields. `owner_type` is the owner's morph
//! name, never a type path.

use laravel::event::Event;
use laravel::str::Uuid;

use crate::enums::RevocationReason;
use crate::keys::HostKey;
use crate::models::AccessReference;

/// A token was issued into a live family (a new session, or a rotation's replacement).
#[derive(Debug, Clone, Event)]
pub struct RefreshTokenIssued {
    /// The new row's key.
    pub token_id: i64,
    /// Its session.
    pub family_id: Uuid,
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_id: HostKey,
}

/// A token was redeemed: the one winner of its compare-and-swap claim.
#[derive(Debug, Clone, Event)]
pub struct RefreshTokenRedeemed {
    /// The redeemed row's key.
    pub token_id: i64,
    /// Its session.
    pub family_id: Uuid,
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_id: HostKey,
}

/// A rotated token was presented again outside the grace: a theft signal. The whole session was
/// revoked. Dispatched only when something was actually revoked.
#[derive(Debug, Clone, Event)]
pub struct RefreshTokenReuseDetected {
    /// The killed session.
    pub family_id: Uuid,
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_id: HostKey,
    /// How many rows the kill revoked or sealed.
    pub revoked_count: u64,
}

/// A session row was revoked (a logout, a revoke-all, a seal …).
#[derive(Debug, Clone, Event)]
pub struct SessionRevoked {
    /// The revoked row's key.
    pub token_id: i64,
    /// Its session.
    pub family_id: Uuid,
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_id: HostKey,
    /// Why.
    pub reason: RevocationReason,
    /// The access token the row was paired with (redacted in `Debug`).
    pub access_reference: Option<AccessReference>,
}
