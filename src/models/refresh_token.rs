use std::fmt;

use crypto_for_rust_laravel::hash::{Digest, HashAlgorithm};
use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model, update};
use laravel::str::Uuid;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use crate::enums::{DeviceType, RevocationReason};
use crate::keys::{self, HostKey};

/// The access-token reference a session is linked to (such as a JWT `jti`). Its `Debug` output is
/// redacted, and it never serializes with the model.
#[derive(Clone, PartialEq, Eq, laravel::Newtype)]
pub struct AccessReference(String);

impl AccessReference {
    /// Wraps `reference`.
    pub fn new(reference: impl Into<String>) -> Self {
        Self(reference.into())
    }

    /// The reference itself.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether it equals `other`, in constant time.
    pub fn matches(&self, other: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.as_bytes()))
    }
}

impl fmt::Debug for AccessReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessReference([redacted])")
    }
}

/// The lower-case hex digest of a refresh token's plaintext, as stored in `token_hash`. Its
/// `Debug` output is redacted, and it never serializes with the model.
#[derive(Clone, PartialEq, Eq, laravel::Newtype)]
pub struct TokenHash(String);

impl TokenHash {
    /// Wraps `digest`.
    pub fn new(digest: impl Into<String>) -> Self {
        Self(digest.into())
    }

    /// The digest itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for TokenHash {
    fn from(digest: String) -> Self {
        Self(digest)
    }
}

impl From<&str> for TokenHash {
    fn from(digest: &str) -> Self {
        Self(digest.to_owned())
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenHash([redacted])")
    }
}

/// One issued refresh token (`refresh_tokens`): a row of a session's family. Only the digest of
/// the plaintext is stored.
///
/// `RefreshToken::query()` sees every row, soft-deleted ones included; the package reads only
/// live rows ([`RefreshToken::not_trashed`]), as the PHP twin's `SoftDeletes` scope does.
/// `token_hash` and `access_reference` never serialize, so a "your devices" endpoint can't leak
/// them.
#[model(table = "refresh_tokens", morph = "refresh_token")]
pub struct RefreshToken {
    /// The key (a row id changes on every rotation; the family id doesn't).
    pub id: i64,
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key: an integer, or a UUID / ULID with the `uuid-keys` / `ulid-keys` feature.
    pub owner_id: HostKey,
    /// The lower-case hex digest of the plaintext.
    #[serde(skip)]
    pub token_hash: TokenHash,
    /// The session: every rotation of a token stays in its family.
    pub family_id: Uuid,
    /// The linked access-token reference.
    #[serde(skip)]
    pub access_reference: Option<AccessReference>,
    /// The client's user agent.
    pub user_agent: Option<String>,
    /// The browser (host-parsed).
    pub browser: Option<String>,
    /// The browser version.
    pub browser_version: Option<String>,
    /// The operating system.
    pub os: Option<String>,
    /// The operating system version.
    pub os_version: Option<String>,
    /// The device type: a [`DeviceType`] value, or any text with
    /// `REFRESH_TOKENS_DEVICE_TYPE_CAST=string`.
    pub device_type: Option<String>,
    /// Whether the client is a bot.
    pub is_bot: Option<bool>,
    /// The country (host-resolved).
    pub country: Option<String>,
    /// The city.
    pub city: Option<String>,
    /// The country code.
    pub country_code: Option<String>,
    /// The client's IP address.
    pub ip_address: Option<String>,
    /// When the session began, inherited verbatim across rotation.
    pub family_started_at: Option<Timestamp>,
    /// The session's hard end, inherited verbatim across rotation; `None` is uncapped.
    pub absolute_expires_at: Option<Timestamp>,
    /// The host's session metadata, merged across rotation. Never secrets.
    pub meta: Option<Json<Map<String, Value>>>,
    /// Why the row was revoked.
    pub revoked_reason: Option<RevocationReason>,
    /// When the row stops being redeemable (sliding, clamped to the absolute end).
    pub expires_at: Timestamp,
    /// When the row was revoked; `None` while it is live.
    pub revoked_at: Option<Timestamp>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
    /// When it was soft-deleted.
    pub deleted_at: Option<Timestamp>,
}

impl RefreshToken {
    /// Live rows: `deleted_at IS NULL` (the PHP `SoftDeletes` scope).
    pub fn not_trashed() -> Condition {
        RefreshToken::deleted_at.is_null()
    }

    /// Soft-deleted rows only (the PHP `onlyTrashed()`).
    pub fn only_trashed() -> Condition {
        RefreshToken::deleted_at.is_not_null()
    }

    /// Rows of exactly this owner: its morph name AND its key (ids collide across owner tables).
    pub fn owned_by(owner_type: &str, owner_id: HostKey) -> Condition {
        RefreshToken::owner_type.eq(owner_type) & RefreshToken::owner_id.eq(owner_id)
    }

    /// Redeemable rows: never revoked and not yet expired.
    pub fn active() -> Condition {
        RefreshToken::revoked_at.is_null() & RefreshToken::expires_at.gt(laravel::now().timestamp())
    }

    /// Rows past their expiry.
    pub fn expired() -> Condition {
        RefreshToken::expires_at.le(laravel::now().timestamp())
    }

    /// Rows of one family.
    pub fn for_family(family_id: Uuid) -> Condition {
        RefreshToken::family_id.eq(family_id)
    }

    /// Rows revoked or expired before `cutoff`.
    pub fn dead_before(cutoff: Timestamp) -> Condition {
        RefreshToken::revoked_at.lt(cutoff) | RefreshToken::expires_at.lt(cutoff)
    }

    /// Whether the token can still be redeemed: never revoked and not yet expired.
    pub fn is_usable(&self) -> bool {
        self.revoked_at.is_none() && self.expires_at > laravel::now().timestamp()
    }

    /// When the session began: the stored `family_started_at`, or the row's own creation time
    /// for a row that predates the column.
    pub fn session_started_at(&self) -> Option<Timestamp> {
        self.family_started_at.or(self.created_at)
    }

    /// The owner, by morph name and key.
    pub fn owner(&self) -> ModelRef {
        ModelRef::new(self.owner_type.clone(), keys::to_ref(&self.owner_id))
    }

    /// The device type, when it is a [`DeviceType`] value.
    pub fn device_kind(&self) -> Option<DeviceType> {
        self.device_type.as_deref().and_then(DeviceType::from_value)
    }

    /// The session metadata (empty when none is stored).
    pub fn session_meta(&self) -> Map<String, Value> {
        self.meta.as_ref().map_or_default(|meta| meta.0.clone())
    }

    /// Whether the row is soft-deleted.
    pub fn trashed(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Soft-deletes the row (stamps `deleted_at`): the package stops seeing it.
    pub async fn trash(&mut self) -> laravel::Result<()> {
        let now = laravel::now().timestamp();
        update!(self { deleted_at: Some(now) }).await
    }

    /// Restores a soft-deleted row.
    pub async fn restore(&mut self) -> laravel::Result<()> {
        update!(self {
            deleted_at: None::<Timestamp>
        })
        .await
    }

    /// Whether `digest` is this row's stored digest, compared in constant time.
    pub(crate) fn digest_matches(&self, digest: &str) -> bool {
        bool::from(self.token_hash.expose().as_bytes().ct_eq(digest.as_bytes()))
    }
}

/// Builds refresh tokens: a placeholder owner, a random digest (never a real plaintext), a new
/// family, a 30-day expiry.
#[factory(RefreshToken)]
pub struct RefreshTokenFactory;

impl RefreshTokenFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<RefreshToken> {
        let now = laravel::now().timestamp();
        let expires_at = now
            .checked_add(SignedDuration::from_hours(30 * 24))
            .unwrap_or(Timestamp::MAX);
        create!(RefreshToken {
            owner_type: "user",
            owner_id: keys::fake(fake),
            token_hash: TokenHash::new(Digest::new(HashAlgorithm::Sha256).hex(laravel::str::random(64))),
            family_id: laravel::str::uuid(),
            access_reference: Some(AccessReference::new(laravel::str::random(32))),
            family_started_at: Some(now),
            expires_at,
        })
    }

    /// Already expired (a day ago).
    #[must_use]
    pub fn expired(self) -> Self {
        self.state(|token, _| {
            let now = laravel::now().timestamp();
            token.expires_at(now.checked_sub(SignedDuration::from_hours(24)).unwrap_or(now))
        })
    }

    /// Revoked a minute ago, with `reason`.
    #[must_use]
    pub fn revoked(self, reason: RevocationReason) -> Self {
        self.state(move |token, _| {
            let now = laravel::now().timestamp();
            token
                .revoked_at(Some(now.checked_sub(SignedDuration::from_mins(1)).unwrap_or(now)))
                .revoked_reason(Some(reason))
        })
    }

    /// In the family `family_id`.
    #[must_use]
    pub fn for_family(self, family_id: Uuid) -> Self {
        self.state(move |token, _| token.family_id(family_id))
    }

    /// Owned by `owner`.
    ///
    /// # Panics
    ///
    /// When the reference's key isn't one this build stores ([`HostKey`]).
    #[must_use]
    pub fn for_owner(self, owner: &ModelRef) -> Self {
        let (kind, id) = owner_parts(owner);
        self.state(move |token, _| token.owner_type(&kind).owner_id(id))
    }
}

// A factory is test tooling: a string key here is a mistake in the test, not host input.
#[allow(clippy::panic)]
fn owner_parts(owner: &ModelRef) -> (String, HostKey) {
    let Some(id) = keys::parse(&owner.id) else {
        panic!(
            "the refresh_tokens.owner_id column holds {} keys; [{}] has the key [{}]",
            keys::described(),
            owner.kind,
            owner.id
        );
    };
    (owner.kind.clone(), id)
}
