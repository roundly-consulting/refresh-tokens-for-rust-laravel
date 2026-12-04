/// The device a session was created from, as the host parsed it (the package never parses a user
/// agent). Every field is written on [`enrich`](crate::RefreshTokensApi::enrich_session), `None`
/// included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceData {
    /// The browser, such as `Firefox`.
    pub browser: Option<String>,
    /// The browser version.
    pub browser_version: Option<String>,
    /// The operating system.
    pub os: Option<String>,
    /// The operating system version.
    pub os_version: Option<String>,
    /// The device type: a [`DeviceType`](crate::DeviceType) value (`desktop`, `mobile` …), or
    /// any text with `REFRESH_TOKENS_DEVICE_TYPE_CAST=string`.
    pub device_type: Option<String>,
    /// Whether the client is a bot.
    pub is_bot: Option<bool>,
}

impl DeviceData {
    /// No device details.
    pub fn new() -> Self {
        Self::default()
    }

    /// The browser.
    #[must_use]
    pub fn browser(mut self, browser: impl Into<String>) -> Self {
        self.browser = Some(browser.into());
        self
    }

    /// The browser version.
    #[must_use]
    pub fn browser_version(mut self, version: impl Into<String>) -> Self {
        self.browser_version = Some(version.into());
        self
    }

    /// The operating system.
    #[must_use]
    pub fn os(mut self, os: impl Into<String>) -> Self {
        self.os = Some(os.into());
        self
    }

    /// The operating system version.
    #[must_use]
    pub fn os_version(mut self, version: impl Into<String>) -> Self {
        self.os_version = Some(version.into());
        self
    }

    /// The device type: a [`DeviceType`](crate::DeviceType) or, with the `string` cast, any text.
    #[must_use]
    pub fn device_type(mut self, device_type: impl Into<String>) -> Self {
        self.device_type = Some(device_type.into());
        self
    }

    /// Whether the client is a bot.
    #[must_use]
    pub fn bot(mut self, is_bot: bool) -> Self {
        self.is_bot = Some(is_bot);
        self
    }
}

/// Where a session was created from, as the host resolved it. Written on
/// [`enrich`](crate::RefreshTokensApi::enrich_session) only when given, `None` fields included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocationData {
    /// The country.
    pub country: Option<String>,
    /// The city.
    pub city: Option<String>,
    /// The country code.
    pub country_code: Option<String>,
    /// The IP address.
    pub ip_address: Option<String>,
}

impl LocationData {
    /// No location details.
    pub fn new() -> Self {
        Self::default()
    }

    /// The country.
    #[must_use]
    pub fn country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// The city.
    #[must_use]
    pub fn city(mut self, city: impl Into<String>) -> Self {
        self.city = Some(city.into());
        self
    }

    /// The country code.
    #[must_use]
    pub fn country_code(mut self, code: impl Into<String>) -> Self {
        self.country_code = Some(code.into());
        self
    }

    /// The IP address.
    #[must_use]
    pub fn ip_address(mut self, ip: impl Into<String>) -> Self {
        self.ip_address = Some(ip.into());
        self
    }
}
