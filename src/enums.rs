//! The package's closed sets, with the PHP twin's stored values.

use enums_for_rust_laravel::Helpers;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

/// Why a refresh token was revoked, written on every revocation so sessions and audit trails can
/// explain how each token died (`revoked_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// Superseded by a rotation.
    Rotated,
    /// An explicit single-session logout.
    Logout,
    /// A global logout or revoke-all.
    LogoutAll,
    /// The family revoke on a theft signal.
    ReuseDetected,
    /// Swept past expiry.
    Expired,
    /// An admin or host revocation.
    Manual,
    /// A password, two-factor or passkey change.
    CredentialsChanged,
    /// The owner was disabled or deleted.
    AccountDisabled,
    /// Evicted by a per-owner session cap.
    SessionLimit,
    /// Any other security response.
    Security,
}

impl RevocationReason {
    /// The stored value, such as `logout_all`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rotated => "rotated",
            Self::Logout => "logout",
            Self::LogoutAll => "logout_all",
            Self::ReuseDetected => "reuse_detected",
            Self::Expired => "expired",
            Self::Manual => "manual",
            Self::CredentialsChanged => "credentials_changed",
            Self::AccountDisabled => "account_disabled",
            Self::SessionLimit => "session_limit",
            Self::Security => "security",
        }
    }
}

/// The class of device a session was created from. The host supplies it, already parsed, through
/// [`DeviceData`](crate::data::DeviceData); the package never parses a user agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    /// A desktop or laptop.
    Desktop,
    /// A phone.
    Mobile,
    /// A tablet.
    Tablet,
    /// A crawler or other bot.
    Bot,
    /// Not known.
    Unknown,
}

impl DeviceType {
    /// Every case, in declaration order.
    pub const ALL: [Self; 5] = [Self::Desktop, Self::Mobile, Self::Tablet, Self::Bot, Self::Unknown];

    /// The stored value, such as `mobile`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Tablet => "tablet",
            Self::Bot => "bot",
            Self::Unknown => "unknown",
        }
    }

    /// The case stored as `value`.
    pub fn from_value(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|case| case.as_str() == value)
    }
}

impl From<DeviceType> for String {
    fn from(device: DeviceType) -> Self {
        device.as_str().to_owned()
    }
}

/// How a redemption attempt failed, as far as a caller may know (the PHP `RedemptionFailure`).
///
/// `Superseded` is the one benign failure: the token was rotated moments ago (inside
/// `REFRESH_TOKENS_ROTATION_GRACE`) and its session lives on. Every other failure (unknown,
/// expired, revoked, reused, another owner type) is `Refused`, indistinguishable from the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum RedemptionFailure {
    /// The redemption succeeded.
    None,
    /// Rotated moments ago; the session lives on.
    Superseded,
    /// Anything else.
    Refused,
}
