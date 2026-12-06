//! A host owner table keyed by UUID or ULID (the `uuid-keys` / `ulid-keys` builds).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("members", |table| {
            #[cfg(feature = "uuid-keys")]
            table.uuid("id").primary();
            #[cfg(feature = "ulid-keys")]
            table.ulid("id").primary();
            table.string("name");
            table.timestamps();
            table.soft_deletes();
        })
        .await
}
