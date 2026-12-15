//! The `refresh_tokens` column set, for a host that adopts an existing tokens table in its own
//! migration (the PHP `RefreshTokenBlueprint`). The package's migration builds its table with it.

use laravel::db::schema::Blueprint;

/// The width of `access_reference`. `issue()` and `rotate()` refuse a longer reference before any
/// query, so no engine ever sees one.
pub const ACCESS_REFERENCE_LENGTH: u32 = 64;

/// The width of `ip_address`: an IPv6 address in its longest text form.
pub const IP_ADDRESS_LENGTH: u32 = 45;

/// Every column of the `refresh_tokens` table: the key, the `owner` morph (integer, UUID or ULID
/// keys, as the build's [`HostKey`](crate::HostKey)), the rotation core, the
/// device and location metadata, the session columns and the lifecycle columns.
///
/// ```ignore
/// tx.schema().create("refresh_tokens", |table| {
///     refresh_tokens_for_rust_laravel::schema::columns(table);
/// });
/// ```
pub fn columns(table: &mut Blueprint) {
    table.id();
    // `REFRESH_TOKENS_KEY_TYPE`: the crate's `uuid-keys` / `ulid-keys` feature picks the columns.
    #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
    table.morphs("owner");
    #[cfg(feature = "uuid-keys")]
    table.uuid_morphs("owner");
    #[cfg(feature = "ulid-keys")]
    table.ulid_morphs("owner");

    // Auth / rotation core. 128 characters fit the widest allowed digest (sha512 hex).
    table.string("token_hash").length(128).unique();
    table.uuid("family_id").index();
    table
        .string("access_reference")
        .length(ACCESS_REFERENCE_LENGTH)
        .nullable()
        .index();

    // Device metadata (host-supplied by enrich, carried forward on rotation).
    table.text("user_agent").nullable();
    table.string("browser").nullable();
    table.string("browser_version").nullable();
    table.string("os").nullable();
    table.string("os_version").nullable();
    table.string("device_type").nullable();
    table.boolean("is_bot").nullable();

    // Geolocation metadata (host-supplied by enrich, carried forward on rotation).
    table.string("country").nullable();
    table.string("city").nullable();
    table.string("country_code").nullable();
    table.string("ip_address").length(IP_ADDRESS_LENGTH).nullable();

    add_session_columns(table);

    // Lifecycle.
    table.string("revoked_reason").nullable();
    table.timestamp("expires_at").index();
    table.timestamp("revoked_at").nullable().index();
    table.timestamps();
    table.soft_deletes();
}

/// The session columns every row of a family inherits: when the family started, its hard
/// absolute end, and the host's session metadata. All three are nullable, so a host can add them
/// to a populated table and backfill them afterwards.
///
/// ```ignore
/// tx.schema().alter("refresh_tokens", |table| {
///     refresh_tokens_for_rust_laravel::schema::add_session_columns(table);
/// });
/// ```
pub fn add_session_columns(table: &mut Blueprint) {
    table.timestamp("family_started_at").nullable();
    table.timestamp("absolute_expires_at").nullable();
    table.jsonb("meta").nullable();
}
