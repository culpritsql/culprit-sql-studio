//! Host registration of compiled authentication profile providers with Workspace's cloud-CLI runner.
use culprit_auth::CredentialProfileRegistry;
#[cfg(any(feature = "auth-azure", feature = "auth-aws"))]
use std::sync::Arc;

pub(crate) fn profile_registry() -> CredentialProfileRegistry {
    register(false)
}

#[cfg(feature = "analytical-delivery")]
pub(crate) fn collector_profile_registry() -> CredentialProfileRegistry {
    register(true)
}

fn register(collector_native_aws: bool) -> CredentialProfileRegistry {
    #[cfg(not(feature = "auth-aws"))]
    let _ = collector_native_aws;
    #[cfg_attr(not(any(feature = "auth-azure", feature = "auth-aws")), allow(unused_mut))]
    let mut registry = CredentialProfileRegistry::default();
    #[cfg(feature = "auth-azure")]
    registry
        .register(Arc::new(culprit_auth_azure::AzureProfileProvider))
        .expect("built-in azure profile kind is valid and unique");
    #[cfg(feature = "auth-aws")]
    {
        let provider = if collector_native_aws {
            culprit_auth_aws::AwsProfileProvider::for_collector(super::aws_commands())
        } else {
            culprit_auth_aws::AwsProfileProvider::new(super::aws_commands())
        };
        registry.register(Arc::new(provider)).expect("built-in aws profile kind is valid and unique");
    }
    registry
}

#[cfg(test)]
mod tests;
