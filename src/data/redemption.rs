use laravel::str::Uuid;
use package_toolkit_for_rust_laravel::database;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::enums::RedemptionFailure;
use crate::error::RefreshTokensError;
use crate::models::RefreshToken;
use crate::traits::HasRefreshTokens;

/// A successful redemption (the PHP `RedemptionResult`): whose token it was, its session, and the
/// now-spent row.
#[derive(Debug, Clone)]
pub struct RedemptionResult {
    /// The owner (morph name and key).
    pub owner: ModelRef,
    /// The session the token belonged to.
    pub family_id: Uuid,
    /// The redeemed row, now revoked as `rotated`.
    pub redeemed_token: RefreshToken,
}

impl RedemptionResult {
    /// The owner as `U`: `None` when the owner is another type, or its row is gone.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn owner_model<U: HasRefreshTokens>(&self) -> Result<Option<U>, RefreshTokensError> {
        if self.owner.kind != U::META.morph {
            return Ok(None);
        }
        let package_toolkit_for_rust_laravel::reference::RefKey::Int(id) = self.owner.id else {
            return Ok(None);
        };
        Ok(database::query::<U>()
            .filter(laravel::db::col(U::META.key.name()).eq(id))
            .first()
            .await?)
    }
}

/// The outcome of [`attempt`](crate::RefreshTokensApi::attempt): the result of a successful
/// redemption, or how it failed as far as a caller may know (the PHP `RedemptionAttempt`).
///
/// [`Superseded`](Self::Superseded) is the one benign failure: the token was rotated moments ago
/// (inside `REFRESH_TOKENS_ROTATION_GRACE`) and its session lives on, so a client that lost a
/// refresh race can keep the tokens the winner got. Everything else is
/// [`Refused`](Self::Refused), indistinguishable from the rest.
#[derive(Debug, Clone)]
pub enum RedemptionAttempt {
    /// The token was redeemed.
    Redeemed(Box<RedemptionResult>),
    /// Rotated moments ago; the session lives on.
    Superseded,
    /// Unknown, expired, revoked, reused, owned by another type, or its owner is gone.
    Refused,
}

impl RedemptionAttempt {
    /// The failure: [`RedemptionFailure::None`] for a redemption.
    pub fn failure(&self) -> RedemptionFailure {
        match self {
            Self::Redeemed(_) => RedemptionFailure::None,
            Self::Superseded => RedemptionFailure::Superseded,
            Self::Refused => RedemptionFailure::Refused,
        }
    }

    /// Whether the token was redeemed.
    pub fn succeeded(&self) -> bool {
        matches!(self, Self::Redeemed(_))
    }

    /// Whether the token was rotated moments ago and its session lives on.
    pub fn superseded(&self) -> bool {
        matches!(self, Self::Superseded)
    }

    /// The redemption, when it succeeded.
    pub fn result(&self) -> Option<&RedemptionResult> {
        match self {
            Self::Redeemed(result) => Some(result.as_ref()),
            _ => None,
        }
    }

    /// The redemption, owned, when it succeeded.
    pub fn into_result(self) -> Option<RedemptionResult> {
        match self {
            Self::Redeemed(result) => Some(*result),
            _ => None,
        }
    }
}
