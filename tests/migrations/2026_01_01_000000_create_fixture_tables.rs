//! Host fixture tables: users (with soft deletes) and API clients, two owner types.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.timestamps();
            table.soft_deletes();
        })
        .await?;
    tx.schema()
        .create("clients", |table| {
            table.id();
            table.string("name");
            table.timestamps();
        })
        .await?;
    tx.schema()
        .create("guests", |table| {
            table.id();
            table.string("name");
            table.timestamps();
        })
        .await
}
