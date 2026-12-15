use laravel::db::Json;
use laravel::model::{create, update};
use laravel::str::Uuid;
use laravel::time::{SignedDuration, Timestamp};
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::{Map, Value};

use crate::config::RefreshTokensConfig;
use crate::data::{IssueContext, NewRefreshToken, PlainTextToken};
use crate::enums::RevocationReason;
use crate::error::{InvalidTokenFamily, RefreshTokensError, Result};
use crate::events::RefreshTokenIssued;
use crate::keys::HostKey;
use crate::models::{AccessReference, RefreshToken, TokenHash};
use crate::owners;
use crate::support::guard;
use crate::support::hasher::TokenHasher;
use crate::support::rows::{self, Owner};

/// Issues a refresh token (the PHP `IssueRefreshTokenAction`): a new session, or the next token
/// of an existing one.
///
/// A continued family inherits its device and location columns, its start, its absolute end and
/// its metadata, and its own lifetime is clamped to that end. A family killed by reuse detection,
/// ended by a revoke or past its end can't be continued; one ended around the insert gets the
/// new row revoked at once.
#[derive(Debug, Clone, Copy, Default)]
pub struct IssueRefreshToken;

impl IssueRefreshToken {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Issues a token to `owner`.
    ///
    /// # Errors
    ///
    /// [`RefreshTokensError::InvalidTokenFamily`] for a family the owner can't continue or root,
    /// [`RefreshTokensError::InvalidTokenConfiguration`] for an unsafe lifetime, access reference
    /// or setting, [`RefreshTokensError::UnregisteredOwner`] /
    /// [`RefreshTokensError::UnsupportedOwnerKey`] for an owner the table can't hold, or a
    /// database failure.
    pub async fn execute(&self, owner: &ModelRef, context: IssueContext) -> Result<NewRefreshToken> {
        let config = RefreshTokensConfig::current();
        assert_context_is_valid(&config, &context)?;
        let owner = Owner::of(owner)?;
        if !owners::owners().await?.contains(&owner.kind) {
            return Err(RefreshTokensError::UnregisteredOwner(owner.kind));
        }

        let now = laravel::now().timestamp();

        // Family ids are UUIDs, case-insensitive values: canonicalised (lower case), so every
        // driver stores, finds and de-duplicates them alike.
        let family_id = context.family_id.as_deref().map(str::to_lowercase);
        let new_family_id = context.new_family_id.as_deref().map(str::to_lowercase);

        let source = match &family_id {
            Some(family_id) => Some(inheritance_source(family_id, &owner, now).await?),
            None => None,
        };
        let new_family = match &new_family_id {
            Some(new_family_id) => Some(assert_family_is_new(new_family_id).await?),
            None => None,
        };

        let hasher = TokenHasher::new(&config);
        let plain = hasher.generate()?;
        let token_hash = hasher.hash(&plain)?;

        let (family_started_at, absolute_expires_at, meta) = if let Some(source) = &source {
            // Verbatim: a row that predates the column falls back to its own start.
            (
                source.session_started_at(),
                source.absolute_expires_at,
                merge_meta(source.meta.as_ref().map(|meta| &meta.0), context.meta),
            )
        } else {
            let absolute = context.absolute_ttl.unwrap_or(config.absolute_ttl);
            let absolute_expires_at = (absolute > 0).then(|| plus(now, absolute));
            (Some(now), absolute_expires_at, merge_meta(None, context.meta))
        };
        let expires_at = expires_at(now, context.ttl.unwrap_or(config.ttl), absolute_expires_at);
        let carried = source.as_ref();

        let mut token = create!(RefreshToken {
            owner_type: owner.kind.clone(),
            owner_id: owner.id,
            token_hash: TokenHash::new(token_hash),
            family_id: carried
                .map(|source| source.family_id)
                .or(new_family)
                .unwrap_or_else(laravel::str::uuid),
            access_reference: context.access_reference,
            ip_address: context
                .ip_address
                .or_else(|| carried.and_then(|source| source.ip_address.clone())),
            user_agent: context
                .user_agent
                .or_else(|| carried.and_then(|source| source.user_agent.clone())),
            browser: carried.and_then(|source| source.browser.clone()),
            browser_version: carried.and_then(|source| source.browser_version.clone()),
            os: carried.and_then(|source| source.os.clone()),
            os_version: carried.and_then(|source| source.os_version.clone()),
            device_type: carried.and_then(|source| source.device_type.clone()),
            is_bot: carried.and_then(|source| source.is_bot),
            country: carried.and_then(|source| source.country.clone()),
            city: carried.and_then(|source| source.city.clone()),
            country_code: carried.and_then(|source| source.country_code.clone()),
            family_started_at: family_started_at,
            absolute_expires_at: absolute_expires_at,
            meta: meta.map(Json),
            expires_at: expires_at,
        })
        .await?;

        // `family_id` isn't unique (a family has many rows), so the pre-insert check and this
        // insert are separate statements: another issue may have rooted the same id in between.
        // Any other row of the family means the id was taken: ours is withdrawn. Two racing roots
        // may both withdraw; neither can end up sharing a family.
        if let Some(new_family_id) = new_family_id
            && family_has_other_rows(&token).await?
        {
            RefreshToken::query()
                .filter(RefreshToken::id.eq(token.id))
                .delete()
                .await?;
            return Err(InvalidTokenFamily::AlreadyExists(new_family_id).into());
        }

        // Reuse detection or a revoke may have ended the family between the liveness check and
        // this insert (either ordering): this replacement must not survive it.
        if let Some(source) = &source {
            recheck_family(&mut token, source, now).await?;
            if token.revoked_at.is_some() {
                return Ok(NewRefreshToken {
                    plain_text: PlainTextToken::new(plain),
                    token,
                });
            }
        }

        RefreshTokenIssued {
            token_id: token.id,
            family_id: token.family_id,
            owner_type: token.owner_type.clone(),
            owner_id: token.owner_id,
        }
        .dispatch()
        .await?;

        Ok(NewRefreshToken {
            plain_text: PlainTextToken::new(plain),
            token,
        })
    }
}

fn assert_context_is_valid(config: &RefreshTokensConfig, context: &IssueContext) -> Result<()> {
    if context.family_id.is_some() && context.new_family_id.is_some() {
        return Err(InvalidTokenFamily::Ambiguous.into());
    }
    guard::assert_can_issue(
        config,
        context.ttl,
        context.absolute_ttl,
        context.access_reference.as_ref().map(AccessReference::expose),
        context.ip_address.as_deref(),
    )?;
    Ok(())
}

/// The newest row of the owner's family `family_id`, which the new token inherits from.
async fn inheritance_source(family_id: &str, owner: &Owner, now: Timestamp) -> Result<RefreshToken> {
    // `family_id` is a UUID column: a malformed value never names a live family, and a strict
    // engine (PostgreSQL) would reject the comparison outright.
    let Some(uuid) = rows::family_id(family_id) else {
        return Err(InvalidTokenFamily::UnknownForOwner(family_id.to_owned()).into());
    };
    let Some(source) = rows::owned(owner)
        .filter(RefreshToken::for_family(uuid))
        .latest(RefreshToken::created_at)
        .latest(RefreshToken::id)
        .first()
        .await?
    else {
        return Err(InvalidTokenFamily::UnknownForOwner(family_id.to_owned()).into());
    };
    if family_has_reuse(uuid, &source.owner_type, source.owner_id).await? {
        return Err(InvalidTokenFamily::ReuseRevoked(family_id.to_owned()).into());
    }
    if ended_by(&source).is_some() {
        return Err(InvalidTokenFamily::Ended(family_id.to_owned()).into());
    }
    if has_expired(&source, now) {
        return Err(InvalidTokenFamily::Expired(family_id.to_owned()).into());
    }
    Ok(source)
}

fn has_expired(source: &RefreshToken, now: Timestamp) -> bool {
    if source.absolute_expires_at.is_some_and(|end| end <= now) {
        return true;
    }
    source.revoked_at.is_none() && source.expires_at <= now
}

/// The reason a revoke other than a rotation ended the row with.
fn ended_by(source: &RefreshToken) -> Option<RevocationReason> {
    match (source.revoked_at, source.revoked_reason) {
        (Some(_), Some(reason)) if reason != RevocationReason::Rotated => Some(reason),
        _ => None,
    }
}

async fn recheck_family(token: &mut RefreshToken, source: &RefreshToken, now: Timestamp) -> Result<()> {
    if family_has_reuse(token.family_id, &token.owner_type, token.owner_id).await? {
        return self_revoke(token, now, RevocationReason::ReuseDetected).await;
    }
    let current = rows::by_id(source.id).first().await?;
    if let Some(ended) = current.as_ref().and_then(ended_by) {
        return self_revoke(token, now, ended).await;
    }
    if let Some(stored) = rows::by_id(token.id).first().await?
        && stored.revoked_at.is_some()
    {
        token.revoked_at = stored.revoked_at;
        token.revoked_reason = stored.revoked_reason;
    }
    Ok(())
}

async fn assert_family_is_new(family_id: &str) -> Result<Uuid> {
    let Some(uuid) = rows::family_id(family_id) else {
        return Err(InvalidTokenFamily::Malformed(family_id.to_owned()).into());
    };
    // Soft-deleted rows included: a trashed family's id is still taken.
    let taken = RefreshToken::query()
        .filter(RefreshToken::for_family(uuid))
        .exists()
        .await?;
    if taken {
        return Err(InvalidTokenFamily::AlreadyExists(family_id.to_owned()).into());
    }
    Ok(uuid)
}

async fn family_has_other_rows(token: &RefreshToken) -> Result<bool> {
    Ok(RefreshToken::query()
        .filter(RefreshToken::for_family(token.family_id))
        .filter(RefreshToken::id.ne(token.id))
        .exists()
        .await?)
}

async fn family_has_reuse(family_id: Uuid, owner_type: &str, owner_id: HostKey) -> Result<bool> {
    Ok(rows::tokens()
        .filter(RefreshToken::for_family(family_id))
        .filter(RefreshToken::owned_by(owner_type, owner_id))
        .filter(RefreshToken::revoked_reason.eq(RevocationReason::ReuseDetected))
        .exists()
        .await?)
}

async fn self_revoke(token: &mut RefreshToken, now: Timestamp, reason: RevocationReason) -> Result<()> {
    update!(rows::by_id(token.id).filter(RefreshToken::revoked_at.is_null()) {
        revoked_at: Some(now),
        revoked_reason: Some(reason),
    })
    .await?;
    token.revoked_at = Some(now);
    token.revoked_reason = Some(reason);
    Ok(())
}

/// `now + ttl`, clamped to the session's absolute end.
fn expires_at(now: Timestamp, ttl: i64, absolute_expires_at: Option<Timestamp>) -> Timestamp {
    let expires_at = plus(now, ttl);
    match absolute_expires_at {
        Some(end) if end < expires_at => end,
        _ => expires_at,
    }
}

fn plus(now: Timestamp, seconds: i64) -> Timestamp {
    now.checked_add(SignedDuration::from_secs(seconds))
        .unwrap_or(Timestamp::MAX)
}

/// The inherited metadata with `given` merged over it (the given keys win); `None` when empty.
fn merge_meta(inherited: Option<&Map<String, Value>>, given: Option<Map<String, Value>>) -> Option<Map<String, Value>> {
    let mut merged = inherited.cloned().unwrap_or_default();
    merged.extend(given.unwrap_or_default());
    (!merged.is_empty()).then_some(merged)
}
