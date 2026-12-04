use std::fmt;

use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use crate::models::{AccessReference, RefreshToken};

/// What an issue records besides the owner (the PHP `IssueContext`).
///
/// `family_id` continues an existing session (the token inherits its family, device, location,
/// start, absolute end and metadata); `new_family_id` roots a new one under a caller-chosen UUID;
/// neither roots a new one under a random UUID. Giving both is refused.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IssueContext {
    /// The client's IP address (otherwise inherited, when continuing a family).
    pub ip_address: Option<String>,
    /// The client's user agent (otherwise inherited, when continuing a family).
    pub user_agent: Option<String>,
    /// The access token this refresh token is paired with (at most 64 bytes).
    pub access_reference: Option<AccessReference>,
    /// The family to continue.
    pub family_id: Option<String>,
    /// The UUID to root a new family under.
    pub new_family_id: Option<String>,
    /// The sliding lifetime in seconds (at least 1; `REFRESH_TOKENS_TTL` otherwise).
    pub ttl: Option<i64>,
    /// The absolute session cap in seconds for a new family (`0` uncapped;
    /// `REFRESH_TOKENS_ABSOLUTE_TTL` otherwise). A continued family keeps its own.
    pub absolute_ttl: Option<i64>,
    /// Host session metadata, merged over the inherited one (the given keys win). Never secrets.
    pub meta: Option<Map<String, Value>>,
}

impl IssueContext {
    /// An empty context: a new family, the configured lifetimes.
    pub fn new() -> Self {
        Self::default()
    }

    /// The client's IP address.
    #[must_use]
    pub fn ip_address(mut self, ip: impl Into<String>) -> Self {
        self.ip_address = Some(ip.into());
        self
    }

    /// The client's user agent.
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// The paired access token's reference.
    #[must_use]
    pub fn access_reference(mut self, reference: impl Into<String>) -> Self {
        self.access_reference = Some(AccessReference::new(reference));
        self
    }

    /// Continues the family `family_id`.
    #[must_use]
    pub fn family_id(mut self, family_id: impl Into<String>) -> Self {
        self.family_id = Some(family_id.into());
        self
    }

    /// Roots a new family under `uuid`.
    #[must_use]
    pub fn new_family_id(mut self, uuid: impl Into<String>) -> Self {
        self.new_family_id = Some(uuid.into());
        self
    }

    /// The sliding lifetime in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: i64) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// The absolute session cap in seconds (`0` uncapped).
    #[must_use]
    pub fn absolute_ttl(mut self, seconds: i64) -> Self {
        self.absolute_ttl = Some(seconds);
        self
    }

    /// Host session metadata.
    #[must_use]
    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = Some(meta);
        self
    }
}

/// A freshly minted plaintext refresh token. It is shown once, to the client, and never stored:
/// its `Debug` output is redacted and it doesn't serialize.
#[derive(Clone)]
pub struct PlainTextToken(String);

impl PlainTextToken {
    pub(crate) fn new(plain: String) -> Self {
        Self(plain)
    }

    /// The plaintext, to hand to the client.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The plaintext, owned.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for PlainTextToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PlainTextToken([redacted])")
    }
}

impl PartialEq for PlainTextToken {
    /// Compared in constant time.
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for PlainTextToken {}

/// An issued token: the plaintext for the client and the stored row (the PHP `NewRefreshToken`).
#[derive(Debug, Clone)]
pub struct NewRefreshToken {
    /// The plaintext, shown once.
    pub plain_text: PlainTextToken,
    /// The stored row. It is already revoked when reuse detection or a revoke ended its family
    /// around the insert.
    pub token: RefreshToken,
}

/// A session row to act on: its key, or the row already loaded (which skips the lookup, as PHP's
/// `RefreshToken|int` parameters do).
#[derive(Debug, Clone)]
pub enum Session {
    /// The row's key.
    Id(i64),
    /// The row.
    Row(Box<RefreshToken>),
}

impl Session {
    /// The row's key.
    pub fn id(&self) -> i64 {
        match self {
            Self::Id(id) => *id,
            Self::Row(row) => row.id,
        }
    }
}

impl From<i64> for Session {
    fn from(id: i64) -> Self {
        Self::Id(id)
    }
}

impl From<RefreshToken> for Session {
    fn from(row: RefreshToken) -> Self {
        Self::Row(Box::new(row))
    }
}

impl From<&RefreshToken> for Session {
    fn from(row: &RefreshToken) -> Self {
        Self::Row(Box::new(row.clone()))
    }
}
