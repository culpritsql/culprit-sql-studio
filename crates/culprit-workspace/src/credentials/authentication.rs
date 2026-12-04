//! Provider selection and lifecycle dispatch; no native token, tenant or sign-in policy lives here.
use culprit_auth::{
    AuthenticationInput, AuthenticationOptions, AuthenticationService, DatabaseAuthentication, DatabaseCredential,
    DatabaseTokenRequest, SecretStore, SignInHandler,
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
        self.insert(AuthenticationAdapter::Azure(Arc::new(provider)));
        self
    }

    #[cfg(feature = "auth-aws")]
    pub(super) fn with_aws(mut self, provider: culprit_auth_aws::AwsCli) -> Self {
        self.insert(AuthenticationAdapter::Aws(Arc::new(provider)));
        self
    }

    pub fn register(&mut self, provider: Arc<dyn DatabaseAuthentication>) {
        self.insert(AuthenticationAdapter::Extension(provider));
    }

    fn insert(&mut self, provider: AuthenticationAdapter) {
        self.0.retain(|existing| existing.adapter().auth_kind() != provider.adapter().auth_kind());
        self.0.push(provider);
    }

    fn select(&self, auth: AuthKind) -> Result<&AuthenticationAdapter> {
        self.0
            .iter()
            .find(|provider| provider.adapter().auth_kind() == auth)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("engine.credentials.auth_unavailable")))
    }

    pub(crate) fn sign_out_connections(
        &self,
        connections: &[ConnectionSpec],
        secrets: &dyn SecretStore,
    ) -> Result<usize> {
        let options: Vec<_> = connections.iter().map(options_for).collect();
        self.sign_out(&options, secrets)
    }

    pub(crate) async fn credential_in(
        &self,
        connection: ResolvedConnection<'_>,
        secrets: &dyn SecretStore,
    ) -> Result<DatabaseCredential> {
        match self.select(connection.wire().auth)? {
            #[cfg(feature = "auth-azure")]
            AuthenticationAdapter::Azure(provider) => provider.credential_in(connection, secrets).await,
            #[cfg(feature = "auth-aws")]
            AuthenticationAdapter::Aws(provider) => provider.credential_in(connection).await,
            AuthenticationAdapter::Extension(provider) => {
                let spec = connection.wire();
                provider
                    .credential(
                        AuthenticationInput {
                            request: DatabaseTokenRequest {
                                engine: connection.engine(),
                                host: &spec.host,
                                port: spec.port,
                                username: spec.user.as_deref(),
                                region: spec.option("region"),
                            },
                            kind: spec.auth,
                            options: options_for(spec),
                        },
                        secrets,
                    )
                    .await
            }
        }
    }
}

#[async_trait::async_trait]
impl AuthenticationService for AuthenticationRegistry {
    async fn credential(
        &self,
        input: AuthenticationInput<'_>,
        secrets: &dyn SecretStore,
    ) -> Result<DatabaseCredential> {
        self.select(input.kind)?.adapter().credential(input, secrets).await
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
        let mut removed = 0;
        for provider in &self.0 {
            removed += provider.adapter().sign_out(options, secrets)?;
        }
        Ok(removed)
    }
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
