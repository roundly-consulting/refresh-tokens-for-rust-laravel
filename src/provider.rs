//! The service provider: config, the API, the owner registry, the access-token revoker, the
//! migration and the prune command.

use std::fmt;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::RefreshTokensConfig;
use crate::contract::RefreshTokensApi;
use crate::manager::RefreshTokensManager;
use crate::owners::Owners;
use crate::revoker::{AccessTokenRevoker, NullAccessTokenRevoker};
use crate::traits::HasRefreshTokens;

laravel::db::migrations!(fn migrations = "database/migrations");

type Registration = Arc<dyn Fn(&mut Owners) + Send + Sync>;

/// Registers the package: config (checked at boot), the API, the migration, the
/// `refresh-tokens:prune` command, the no-op [`AccessTokenRevoker`], and every owner type.
///
/// ```ignore
/// providers.add(RefreshTokensServiceProvider::new().owner::<User>());
/// ```
#[derive(Clone, Default)]
pub struct RefreshTokensServiceProvider {
    owners: Vec<Registration>,
}

impl fmt::Debug for RefreshTokensServiceProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshTokensServiceProvider")
            .field("owners", &self.owners.len())
            .finish()
    }
}

impl RefreshTokensServiceProvider {
    /// The provider, with no owner types yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the host model `U` as a token owner: tokens can be issued to it, and a redeem
    /// checks that its row still exists.
    #[must_use]
    pub fn owner<U: HasRefreshTokens>(mut self) -> Self {
        self.owners.push(Arc::new(Owners::register::<U>));
        self
    }
}

impl ServiceProvider for RefreshTokensServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        app.instance_as(Arc::new(RefreshTokensManager) as Arc<dyn RefreshTokensApi>);
        // The package works standalone; a host (a jti denylist) binds its own revoker.
        app.instance_as(Arc::new(NullAccessTokenRevoker) as Arc<dyn AccessTokenRevoker>);
        let mut owners = Owners::default();
        for registration in &self.owners {
            registration(&mut owners);
        }
        app.instance(owners);
        if app.config().section::<RefreshTokensConfig>().run_migrations {
            app.migrations().add(migrations());
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config().section::<RefreshTokensConfig>().validate()?;
        // A redeem needs the owner registry; a host that rebound it to nothing fails here, at boot.
        app.resolve::<Owners>().await?;
        Ok(())
    }
}
