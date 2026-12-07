//! Provider selection and lifecycle dispatch; no native token, tenant or sign-in policy lives here.
use culprit_auth::{
    AuthenticationInput, AuthenticationOptions, AuthenticationService, CredentialProfileKind, DatabaseAuthentication,
    DatabaseCredential, DatabaseTokenRequest, ScopedSecretStore, SecretStore, SignInHandler,
};
use culprit_core::{AuthKind, ConnectionSpec, Error, ErrorCode, ResolvedConnection, Result, t};
use std::sync::Arc;

enum AuthenticationAdapter {
    #[cfg(feature = "auth-azure")]
    Azure(Arc<culprit_auth_azure::entra::EntraAuth>),
    #[cfg(feature = "auth-aws")]
    Aws(Arc<culprit_auth_aws::AwsCli>),
    Extension(Arc<dyn DatabaseAuthentication>),
}

impl AuthenticationAdapter {
    fn adapter(&self) -> &dyn DatabaseAuthentication {
        match self {
            #[cfg(feature = "auth-azure")]
            Self::Azure(provider) => provider.as_ref(),
            #[cfg(feature = "auth-aws")]
            Self::Aws(provider) => provider.as_ref(),
            Self::Extension(provider) => provider.as_ref(),
        }
    }
}

#[derive(Default)]
pub(crate) struct AuthenticationRegistry(Vec<AuthenticationAdapter>);

impl AuthenticationRegistry {
    #[cfg(feature = "auth-azure")]
    pub(super) fn with_azure(mut self, provider: culprit_auth_azure::entra::EntraAuth) -> Self {
        self.insert(AuthenticationAdapter::Azure(Arc::new(provider)))
            .expect("built-in entra authentication provider is valid and unique");
        self
    }

    #[cfg(feature = "auth-aws")]
    pub(super) fn with_aws(mut self, provider: culprit_auth_aws::AwsCli) -> Self {
        self.insert(AuthenticationAdapter::Aws(Arc::new(provider)))
            .expect("built-in aws-iam authentication provider is valid and unique");
        self
    }

    pub fn register(&mut self, provider: Arc<dyn DatabaseAuthentication>) -> Result<()> {
        self.insert(AuthenticationAdapter::Extension(provider))
    }

    fn insert(&mut self, provider: AuthenticationAdapter) -> Result<()> {
        let kind = provider.adapter().auth_kind();
        if !kind.uses_token_provider() || self.has_provider(&kind) {
            return Err(Error::invalid(t!("engine.credentials.invalid_profile")));
        }
        self.0.push(provider);
        Ok(())
    }

    pub(crate) fn has_provider(&self, auth: &AuthKind) -> bool {
        self.0.iter().any(|provider| provider.adapter().auth_kind() == *auth)
    }

    fn select(&self, auth: &AuthKind) -> Result<&AuthenticationAdapter> {
        self.0
            .iter()
            .find(|provider| provider.adapter().auth_kind() == *auth)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("engine.credentials.auth_unavailable")))
    }

    /// Sign out every registered authentication provider, handing each provider only the options of
    /// connections that use its own `AuthKind` and only its own scoped secret namespace.
    pub(crate) fn sign_out_connections(
        &self,
        connections: &[ConnectionSpec],
        secrets: &dyn SecretStore,
    ) -> Result<usize> {
        let mut removed = 0;
        for provider in &self.0 {
            let adapter = provider.adapter();
            let kind = adapter.auth_kind();
            let options: Vec<_> = connections.iter().filter(|spec| spec.auth == kind).map(options_for).collect();
            let scoped = ScopedSecretStore::new(auth_kind_namespace(&kind)?, secrets);
            removed += adapter.sign_out(&options, &scoped)?;
        }
        Ok(removed)
    }

    pub(crate) async fn credential_in(
        &self,
        connection: ResolvedConnection<'_>,
        secrets: &dyn SecretStore,
    ) -> Result<DatabaseCredential> {
        let wire = connection.wire();
        let input = AuthenticationInput {
            request: DatabaseTokenRequest {
                engine: connection.engine(),
                host: &wire.host,
                port: wire.port,
                username: wire.user.as_deref(),
                region: wire.option("region"),
            },
            kind: wire.auth.clone(),
            options: options_for(wire),
        };
        self.credential(input, secrets).await
    }
}

#[async_trait::async_trait]
impl AuthenticationService for AuthenticationRegistry {
    async fn credential(
        &self,
        input: AuthenticationInput<'_>,
        secrets: &dyn SecretStore,
    ) -> Result<DatabaseCredential> {
        let adapter = self.select(&input.kind)?.adapter();
        let scoped = ScopedSecretStore::new(auth_kind_namespace(&adapter.auth_kind())?, secrets);
        adapter.credential(input, &scoped).await
    }
    fn set_sign_in_handler(&self, handler: Option<SignInHandler>) {
        for provider in &self.0 {
            provider.adapter().set_sign_in_handler(handler.clone());
        }
    }
    fn cancel_sign_in(&self) {
        for provider in &self.0 {
            provider.adapter().cancel_sign_in();
        }
    }
    fn sign_out(&self, options: &[AuthenticationOptions<'_>], secrets: &dyn SecretStore) -> Result<usize> {
        if !options.is_empty() {
            return Err(Error::invalid(t!("engine.credentials.invalid_profile")));
        }
        let mut removed = 0;
        for provider in &self.0 {
            let adapter = provider.adapter();
            let scoped = ScopedSecretStore::new(auth_kind_namespace(&adapter.auth_kind())?, secrets);
            removed += adapter.sign_out(&[], &scoped)?;
        }
        Ok(removed)
    }
}

/// Temporary bridge from `AuthKind` to `CredentialProfileKind` secret namespace; deleted by builder D.
fn auth_kind_namespace(kind: &AuthKind) -> Result<CredentialProfileKind> {
    if !kind.uses_token_provider() {
        return Err(Error::new(ErrorCode::Unsupported, t!("engine.credentials.auth_unavailable")));
    }
    CredentialProfileKind::parse(kind.as_str())
}

#[cfg(test)]
mod tests;

fn options_for(spec: &ConnectionSpec) -> AuthenticationOptions<'_> {
    AuthenticationOptions {
        tenant: spec.option("entra-tenant"),
        client_id: spec.option("entra-client-id"),
        login: spec.option("entra-login"),
    }
}
