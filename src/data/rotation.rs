use laravel::str::Uuid;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, Value};

use crate::data::NewRefreshToken;
use crate::models::AccessReference;

/// What a rotation records on the replacement (the PHP `RotationContext`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RotationContext {
    /// Only redeem a token of this owner type (a morph name).
    pub owner_type: Option<String>,
    /// The client's IP address (otherwise inherited).
    pub ip_address: Option<String>,
    /// The client's user agent (otherwise inherited).
    pub user_agent: Option<String>,
    /// The new access token's reference (at most 64 bytes).
    pub access_reference: Option<AccessReference>,
    /// The replacement's sliding lifetime in seconds (at least 1).
    pub ttl: Option<i64>,
    /// Session metadata merged over the inherited one.
    pub meta: Option<Map<String, Value>>,
}

impl RotationContext {
    /// An empty context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Only redeem a token of the owner type `morph`.
    #[must_use]
    pub fn owner_type(mut self, morph: impl Into<String>) -> Self {
        self.owner_type = Some(morph.into());
        self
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

    /// The new access token's reference.
    #[must_use]
    pub fn access_reference(mut self, reference: impl Into<String>) -> Self {
        self.access_reference = Some(AccessReference::new(reference));
        self
    }

    /// The replacement's sliding lifetime in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: i64) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// Session metadata.
    #[must_use]
    pub fn meta(mut self, meta: Map<String, Value>) -> Self {
        self.meta = Some(meta);
        self
    }
}

/// A rotation (the PHP `RotationResult`): the owner, the replacement and the session.
#[derive(Debug, Clone)]
pub struct RotationResult {
    /// The owner.
    pub owner: ModelRef,
    /// The replacement token.
    pub new_refresh_token: NewRefreshToken,
    /// The session the redeemed token belonged to (the replacement's too).
    pub redeemed_family_id: Uuid,
}
