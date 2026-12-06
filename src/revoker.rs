//! The access-token seam: how a refresh-token revoke reaches the short-lived access token its
//! session holds (the PHP `AccessTokenRevoker`).

use std::sync::Mutex;

use package_toolkit_for_rust_laravel::async_trait;

/// Denies an access token by its reference (such as a JWT `jti`). The package calls it whenever
/// a session it linked ends: a logout, a revoke-all, a reuse kill, a seal.
///
/// The default ([`NullAccessTokenRevoker`]) does nothing, so the package works standalone; a
/// host binds its own (a jti denylist) with
/// `app.instance_as(Arc::new(MyRevoker) as Arc<dyn AccessTokenRevoker>)`.
#[async_trait]
pub trait AccessTokenRevoker: Send + Sync {
    /// Denies the access token `access_reference` names. Never log the reference.
    ///
    /// # Errors
    ///
    /// The host's failure, which the revoking call returns.
    async fn revoke(&self, access_reference: &str) -> laravel::Result<()>;
}

/// The default revoker: access-token revocation is a host concern.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullAccessTokenRevoker;

#[async_trait]
impl AccessTokenRevoker for NullAccessTokenRevoker {
    async fn revoke(&self, _access_reference: &str) -> laravel::Result<()> {
        Ok(())
    }
}

/// A recording revoker for tests (the PHP `FakeAccessTokenRevoker`): it keeps every reference
/// it was asked to deny, and its `assert_*` helpers panic with the PHP twin's messages.
#[derive(Debug, Default)]
pub struct FakeAccessTokenRevoker {
    revoked: Mutex<Vec<String>>,
}

impl FakeAccessTokenRevoker {
    /// An empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every reference denied so far, in order.
    pub fn revoked(&self) -> Vec<String> {
        self.revoked.lock().map_or_default(|revoked| revoked.clone())
    }

    /// Panics unless `access_reference` was denied.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[track_caller]
    pub fn assert_revoked(&self, access_reference: &str) {
        assert!(
            self.revoked().iter().any(|revoked| revoked == access_reference),
            "Expected access reference [{access_reference}] to be revoked, but it was not."
        );
    }

    /// Panics when `access_reference` was denied.
    ///
    /// # Panics
    ///
    /// When it was.
    #[track_caller]
    pub fn assert_not_revoked(&self, access_reference: &str) {
        assert!(
            !self.revoked().iter().any(|revoked| revoked == access_reference),
            "Expected access reference [{access_reference}] not to be revoked, but it was."
        );
    }

    /// Panics when anything was denied.
    ///
    /// # Panics
    ///
    /// When something was.
    #[track_caller]
    pub fn assert_nothing_revoked(&self) {
        let count = self.revoked().len();
        assert!(
            count == 0,
            "Expected no access references to be revoked, but {count} were."
        );
    }

    /// Panics unless exactly `count` references were denied.
    ///
    /// # Panics
    ///
    /// When another number was.
    #[track_caller]
    pub fn assert_revoked_count(&self, count: usize) {
        let actual = self.revoked().len();
        assert!(
            actual == count,
            "Expected {count} access reference(s) to be revoked, but {actual} were."
        );
    }
}

#[async_trait]
impl AccessTokenRevoker for FakeAccessTokenRevoker {
    async fn revoke(&self, access_reference: &str) -> laravel::Result<()> {
        if let Ok(mut revoked) = self.revoked.lock() {
            revoked.push(access_reference.to_owned());
        }
        Ok(())
    }
}

/// Denies `access_reference` through the bound revoker (the provider binds the null one). A
/// host binding that fails to resolve is an error, as PHP's container throws: a logout must
/// never report success while the access token stays alive.
pub(crate) async fn revoke(access_reference: &str) -> laravel::Result<()> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn AccessTokenRevoker>()
        .await?
        .revoke(access_reference)
        .await
}
