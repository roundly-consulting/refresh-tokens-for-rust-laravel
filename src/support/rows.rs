//! The read roots every action shares: live rows only, as the PHP twin's `SoftDeletes` scope
//! adds `deleted_at IS NULL` to every query (and every update) it builds.

use laravel::db::Builder;
use laravel::str::Uuid;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::error::RefreshTokensError;
use crate::keys::{self, HostKey};
use crate::models::RefreshToken;

/// Every live (not soft-deleted) row.
pub(crate) fn tokens() -> Builder<RefreshToken> {
    RefreshToken::query().filter(RefreshToken::not_trashed())
}

/// The live row with key `id`.
pub(crate) fn by_id(id: i64) -> Builder<RefreshToken> {
    tokens().filter(RefreshToken::id.eq(id))
}

/// The live rows of `row`'s lineage: its family, under its exact owner (morph name and key).
pub(crate) fn lineage(row: &RefreshToken) -> Builder<RefreshToken> {
    tokens()
        .filter(RefreshToken::for_family(row.family_id))
        .filter(RefreshToken::owned_by(&row.owner_type, row.owner_id))
}

/// The live rows of `owner`.
pub(crate) fn owned(owner: &Owner) -> Builder<RefreshToken> {
    tokens().filter(RefreshToken::owned_by(&owner.kind, owner.id))
}

/// An owner as the table stores it: a morph name and the build's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub(crate) kind: String,
    pub(crate) id: HostKey,
}

impl Owner {
    /// `owner`, when its key fits the `owner_id` column in its canonical spelling: an integer or
    /// `"5"` (never `"05"`, `"+5"` or `" 5"`), or a UUID / ULID in the string-key builds.
    pub(crate) fn of(owner: &ModelRef) -> Result<Self, RefreshTokensError> {
        keys::parse(&owner.id).map_or_else(
            || {
                Err(RefreshTokensError::UnsupportedOwnerKey(format!(
                    "{}#{}",
                    owner.kind, owner.id
                )))
            },
            |id| {
                Ok(Self {
                    kind: owner.kind.clone(),
                    id,
                })
            },
        )
    }
}

/// `value` as a family id, when it is a canonical (hyphenated, any-case) UUID: the PHP
/// `Str::isUuid` rule. The braced, URN and unhyphenated forms the `uuid` crate also reads are
/// refused, as PHP refuses them.
pub(crate) fn family_id(value: &str) -> Option<Uuid> {
    let bytes = value.as_bytes();
    let canonical = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    if canonical { Uuid::try_parse(value).ok() } else { None }
}
