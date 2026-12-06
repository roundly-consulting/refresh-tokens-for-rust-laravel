//! The `refresh_tokens` table: one row per issued token, a family of rows per session
//! ([`crate::schema::columns`]).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("refresh_tokens", crate::schema::columns)
        .await
}
