//! The owner types the host registered (`RefreshTokensServiceProvider::new().owner::<User>()`).
//!
//! PHP resolves a row's owner through `morphTo`, so a redeem can tell a live owner from a deleted
//! one. Laravel Rust has no global morph map, so the provider records, per morph name, how to ask
//! whether an owner row still exists.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::db::{self, col};

use crate::error::RefreshTokensError;
use crate::keys::HostKey;
use crate::traits::HasRefreshTokens;

type ExistsFuture = Pin<Box<dyn Future<Output = laravel::Result<bool>> + Send>>;
type Exists = Arc<dyn Fn(HostKey) -> ExistsFuture + Send + Sync>;

/// The registered owner types, by morph name.
#[derive(Clone, Default)]
pub(crate) struct Owners {
    entries: HashMap<&'static str, Exists>,
}

impl std::fmt::Debug for Owners {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kinds: Vec<&&str> = self.entries.keys().collect();
        kinds.sort();
        formatter.debug_struct("Owners").field("kinds", &kinds).finish()
    }
}

impl Owners {
    /// Registers `U` under its morph name.
    pub(crate) fn register<U: HasRefreshTokens>(&mut self) {
        self.entries
            .insert(U::META.morph, Arc::new(|id| Box::pin(exists::<U>(id))));
    }

    /// Whether `kind` is a registered owner type.
    pub(crate) fn contains(&self, kind: &str) -> bool {
        self.entries.contains_key(kind)
    }

    /// Whether the owner `kind#id` is registered and its row still exists (and, for a model that
    /// emulates soft deletes, isn't trashed), as PHP's `morphTo` resolves it.
    pub(crate) async fn exists(&self, kind: &str, id: HostKey) -> Result<bool, RefreshTokensError> {
        match self.entries.get(kind) {
            Some(exists) => Ok(exists(id).await?),
            None => Ok(false),
        }
    }
}

async fn exists<U: HasRefreshTokens>(id: HostKey) -> laravel::Result<bool> {
    // Through the model's own query, so an owner on a named connection is looked up there.
    let query = package_toolkit_for_rust_laravel::database::query::<U>().filter(col(U::META.key.name()).eq(id));
    let query = match U::DELETED_AT {
        Some(deleted_at) => query.filter(col(deleted_at).is_null()),
        None => query,
    };
    query.exists().await
}

/// The registry of the running application.
pub(crate) async fn owners() -> Result<Arc<Owners>, RefreshTokensError> {
    Ok(Arc::from(
        package_toolkit_for_rust_laravel::app::resolve::<Owners>().await?,
    ))
}
