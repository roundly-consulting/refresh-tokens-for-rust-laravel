use laravel::model::update;

use crate::config::{DeviceTypeCast, RefreshTokensConfig};
use crate::data::{DeviceData, LocationData, Session};
use crate::enums::DeviceType;
use crate::error::{RefreshTokensError, Result};
use crate::support::rows;

/// Records the host's device and location details on a session (the PHP `EnrichSessionAction`).
/// The device columns are always written (`None` clears one); the location columns only when a
/// location is given. Rotation carries them forward.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnrichSession;

impl EnrichSession {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Enriches `session`.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::SessionNotFound`] for a key that names no live row,
    /// [`RefreshTokensError::InvalidDeviceType`] for a device type outside
    /// [`DeviceType`] under `REFRESH_TOKENS_DEVICE_TYPE_CAST=enum`, or a database failure.
    pub async fn execute(
        &self,
        session: impl Into<Session>,
        device: DeviceData,
        location: Option<LocationData>,
    ) -> Result<()> {
        let session_id = session.into().id();
        let Some(mut session) = rows::by_id(session_id).first().await? else {
            return Err(RefreshTokensError::SessionNotFound(session_id));
        };

        if RefreshTokensConfig::current().device_type_cast == DeviceTypeCast::Enum
            && let Some(device_type) = &device.device_type
            && DeviceType::from_value(device_type).is_none()
        {
            return Err(RefreshTokensError::InvalidDeviceType(device_type.clone()));
        }

        let location = location.unwrap_or_else(|| crate::data::LocationData {
            country: session.country.clone(),
            city: session.city.clone(),
            country_code: session.country_code.clone(),
            ip_address: session.ip_address.clone(),
        });
        update!(session {
            browser: device.browser,
            browser_version: device.browser_version,
            os: device.os,
            os_version: device.os_version,
            device_type: device.device_type,
            is_bot: device.is_bot,
            country: location.country,
            city: location.city,
            country_code: location.country_code,
            ip_address: location.ip_address,
        })
        .await?;
        Ok(())
    }
}
