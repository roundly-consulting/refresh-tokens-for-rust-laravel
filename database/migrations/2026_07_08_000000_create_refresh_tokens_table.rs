//! The `refresh_tokens` table: one row per issued token, a family of rows per session.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("refresh_tokens", |table| {
            table.id();
            table.morphs("owner");

            // Auth / rotation core. 128 characters fit the widest allowed digest (sha512 hex).
            table.string("token_hash").length(128).unique();
            table.uuid("family_id").index();
            table.string("access_reference").length(64).nullable().index();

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
            table.string("ip_address").length(45).nullable();

            // The session columns every row of a family inherits.
            table.timestamp("family_started_at").nullable();
            table.timestamp("absolute_expires_at").nullable();
            table.jsonb("meta").nullable();

            // Lifecycle.
            table.string("revoked_reason").nullable();
            table.timestamp("expires_at").index();
            table.timestamp("revoked_at").nullable().index();
            table.timestamps();
            table.soft_deletes();
        })
        .await
}
