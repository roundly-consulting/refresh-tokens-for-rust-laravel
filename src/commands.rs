//! The `refresh-tokens:prune` console command, with the PHP twin's name, option and messages.

use laravel::console::{Console, command};

use crate::handle::refresh_tokens;
use crate::support::prune_window::MINIMUM_DAYS;

/// Force-deletes refresh tokens revoked or expired past the retention window.
#[command("refresh-tokens:prune")]
pub async fn prune(
    /// Days past revoke/expiry to retain (min 1; defaults to config).
    #[arg(long)]
    days: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    // Read as text, as PHP's `{--days=}` is: only digits, and at least the floor, so a window
    // that would destroy reuse-detection evidence fails instead of being clamped.
    let mut window = None;
    if let Some(option) = days.as_deref().filter(|days| !days.is_empty()) {
        let parsed = option
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| option.parse::<i64>().ok())
            .flatten()
            .filter(|days| *days >= MINIMUM_DAYS);
        let Some(days) = parsed else {
            console.error(format!(
                "The --days option must be an integer of at least {MINIMUM_DAYS} to preserve reuse-detection evidence."
            ));
            return Ok(1);
        };
        window = Some(days);
    }

    let deleted = refresh_tokens().await?.prune(window).await?;
    console.info(format!("Pruned {deleted} refresh token(s)."));
    Ok(0)
}
