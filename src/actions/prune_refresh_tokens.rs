use crate::error::{InvalidTokenConfiguration, Result};
use crate::models::RefreshToken;
use crate::support::prune_window::{self, MINIMUM_DAYS};

/// Force-deletes rows revoked or expired past the retention window (the PHP
/// `PruneRefreshTokensAction`), soft-deleted ones included.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneRefreshTokens;

impl PruneRefreshTokens {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Prunes rows dead for more than `days` days (`REFRESH_TOKENS_PRUNE_AFTER` when `None`);
    /// returns how many it deleted.
    ///
    /// # Errors
    ///
    /// [`InvalidTokenConfiguration::InvalidPruneWindow`] for a window under one day: pruning a
    /// token revoked minutes ago would destroy reuse-detection evidence. Or a database failure.
    pub async fn execute(&self, days: Option<i64>) -> Result<u64> {
        if let Some(days) = days
            && days < MINIMUM_DAYS
        {
            return Err(InvalidTokenConfiguration::InvalidPruneWindow {
                days,
                minimum: MINIMUM_DAYS,
            }
            .into());
        }
        Ok(RefreshToken::query()
            .filter(RefreshToken::dead_before(prune_window::cutoff(days)))
            .delete()
            .await?)
    }
}
