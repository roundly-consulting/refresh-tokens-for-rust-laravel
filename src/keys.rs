//! The key type of the `owner_id` column (the PHP twin's `refresh-tokens.key_type`), chosen at
//! build time because a model's field type can't follow runtime config.
//!
//! The default build stores integer owner keys (`REFRESH_TOKENS_KEY_TYPE=bigint`). The
//! `uuid-keys` feature stores UUIDs (`uuid`), the `ulid-keys` feature ULIDs (`ulid`);
//! `REFRESH_TOKENS_KEY_TYPE` must name the build's type or the boot stops.

use package_toolkit_for_rust_laravel::reference::RefKey;

#[cfg(all(feature = "ulid-keys", feature = "uuid-keys"))]
compile_error!("enable one of the `ulid-keys` and `uuid-keys` features, not both");

/// An owner's key as the `owner_id` column stores it: an integer by default.
#[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
pub type HostKey = i64;
/// An owner's key as the `owner_id` column stores it (the `ulid-keys` feature), bound and stored
/// lower case as PHP's `HasUlids` writes it.
#[cfg(feature = "ulid-keys")]
pub type HostKey = package_toolkit_for_rust_laravel::ulid::LowerUlid;
/// An owner's key as the `owner_id` column stores it (the `uuid-keys` feature).
#[cfg(feature = "uuid-keys")]
pub type HostKey = laravel::str::Uuid;

/// The owner key type this build stores (`bigint`, `ulid` or `uuid`): what
/// `REFRESH_TOKENS_KEY_TYPE` must say.
#[must_use]
pub const fn host_key_type() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ulid"
    } else if cfg!(feature = "uuid-keys") {
        "uuid"
    } else {
        "bigint"
    }
}

/// The key type in an error message: `integer`, `ULID` or `UUID`.
#[must_use]
pub(crate) const fn described() -> &'static str {
    if cfg!(feature = "ulid-keys") {
        "ULID"
    } else if cfg!(feature = "uuid-keys") {
        "UUID"
    } else {
        "integer"
    }
}

/// `key` as this build's owner key, only in its canonical spelling, so one owner never answers to
/// two keys: an integer as `5` or `"5"` (never `"05"`, `"+5"` or `" 5"`); a UUID in its lowercase
/// hyphenated form; a ULID in its 26 characters, all upper case (as `Ulid` prints it) or all lower
/// case (as PHP's `HasUlids` stores it, and as it is bound), never mixed.
#[must_use]
pub(crate) fn parse(key: &RefKey) -> Option<HostKey> {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        key.as_int()
    }
    #[cfg(feature = "uuid-keys")]
    {
        let RefKey::String(text) = key else {
            return None;
        };
        text.parse::<HostKey>().ok().filter(|uuid| uuid.to_string() == *text)
    }
    #[cfg(feature = "ulid-keys")]
    {
        let RefKey::String(text) = key else {
            return None;
        };
        if *text != text.to_ascii_uppercase() && *text != text.to_ascii_lowercase() {
            return None;
        }
        text.parse::<HostKey>()
            .ok()
            .filter(|ulid| ulid.to_string().eq_ignore_ascii_case(text))
    }
}

/// A stored key as the reference key a model carries.
#[must_use]
#[allow(clippy::trivially_copy_pass_by_ref)] // `HostKey` is `Copy` in every build; one signature for all
pub(crate) fn to_ref(id: &HostKey) -> RefKey {
    RefKey::from(*id)
}

/// A new random key of this build's type, for factories.
#[must_use]
pub(crate) fn fake(fake: &mut laravel::model::Faker) -> HostKey {
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    {
        fake.number(1_i64..=100_000)
    }
    #[cfg(feature = "uuid-keys")]
    {
        let _ = fake;
        laravel::str::uuid7()
    }
    #[cfg(feature = "ulid-keys")]
    {
        let _ = fake;
        HostKey::generate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    #[test]
    fn integer_keys_are_canonical() {
        assert_eq!(parse(&RefKey::Int(7)), Some(7));
        assert_eq!(parse(&RefKey::String("7".into())), Some(7));
        for spelling in ["05", "+5", " 5", "abc", "9223372036854775808"] {
            assert_eq!(parse(&RefKey::String(spelling.into())), None, "{spelling}");
        }
        assert_eq!(to_ref(&9), RefKey::Int(9));
        assert_eq!((host_key_type(), described()), ("bigint", "integer"));
    }

    #[cfg(feature = "uuid-keys")]
    #[test]
    fn uuid_keys_are_canonical() {
        let spelled = "0193b6a2-6f1e-7c3a-9d2b-4c5e6f708192";
        let parsed = parse(&RefKey::String(spelled.into()));
        assert_eq!(parsed.map(|id| id.to_string()).as_deref(), Some(spelled));
        for other in [
            spelled.to_uppercase(),
            spelled.replace('-', ""),
            format!("{{{spelled}}}"),
        ] {
            assert_eq!(parse(&RefKey::String(other.clone())), None, "{other}");
        }
        assert_eq!(parse(&RefKey::Int(5)), None);
        assert_eq!((host_key_type(), described()), ("uuid", "UUID"));
        assert_eq!(parsed.map(|id| to_ref(&id)), Some(RefKey::String(spelled.into())));
    }

    #[cfg(feature = "ulid-keys")]
    #[test]
    fn ulid_keys_are_canonical() {
        let spelled = "01HZY3M5Q8V2N4K6R9T0W1X2Y3";
        let parsed = parse(&RefKey::String(spelled.into()));
        assert_eq!(
            parsed.map(|id| id.to_string()),
            Some(spelled.to_lowercase()),
            "bound lower case"
        );
        assert_eq!(
            parse(&RefKey::String(spelled.to_lowercase())),
            parsed,
            "PHP's lower case"
        );
        assert_eq!(
            parse(&RefKey::String("01hzY3M5Q8V2N4K6R9T0W1X2Y3".into())),
            None,
            "mixed case"
        );
        assert_eq!(parse(&RefKey::String(format!(" {spelled}"))), None);
        assert_eq!(parse(&RefKey::Int(5)), None);
        assert_eq!((host_key_type(), described()), ("ulid", "ULID"));
        assert_eq!(
            parsed.map(|id| to_ref(&id)),
            Some(RefKey::String(spelled.to_lowercase()))
        );
    }
}
