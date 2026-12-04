use crate::actions::AttemptRedemption;
use crate::data::RedemptionResult;
use crate::error::Result;

/// Redeems a plaintext once (the PHP `RedeemRefreshTokenAction`): [`AttemptRedemption`] without
/// the reason it failed.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedeemRefreshToken {
    attempt: AttemptRedemption,
}

impl RedeemRefreshToken {
    /// The action.
    pub fn new() -> Self {
        Self::default()
    }

    /// The redemption, or `None` for any failure.
    ///
    /// # Errors
    ///
    /// As [`AttemptRedemption::execute`].
    pub async fn execute(&self, plain: &str, owner_type: Option<&str>) -> Result<Option<RedemptionResult>> {
        Ok(self.attempt.execute(plain, owner_type).await?.into_result())
    }
}
