use crate::*;
use culprit_model::Secret;
use culprit_model::error::Result;
pub(crate) struct NoIo;
#[async_trait]
impl culprit_auth::CommandRunner for NoIo {
    async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
        panic!("unexpected command")
    }
}
#[async_trait]
impl culprit_auth::CommandClient for NoIo {
    async fn run(&self, _: &[&str]) -> Result<Vec<u8>> {
        panic!("unexpected native command")
    }
}
#[async_trait]
impl culprit_auth::BearerTokenProvider for NoIo {
    async fn bearer_token(&self, _: &str) -> Result<Secret> {
        panic!("unexpected token acquisition")
    }
}
#[async_trait]
impl CloudHttp for NoIo {
    async fn get_bearer(&self, _: &str, _: &Secret, _: u64) -> Result<JsonReply> {
        panic!("unexpected HTTP")
    }
}
pub fn aws() -> AwsCloud {
    AwsCloud::new(Arc::new(NoIo))
}
pub fn azure() -> AzureCloud {
    AzureCloud::new(Arc::new(NoIo), Arc::new(NoIo), Arc::new(NoIo))
}

pub fn connection(name: &str, engine: culprit_model::EngineId, host: &str, database: Option<&str>) -> CloudConnection {
    let engine = culprit_portable_roster::builtin_roster().resolve(&engine).unwrap();
    let profile = engine.spec();
    CloudConnection {
        name: name.into(),
        engine_tag: culprit_model::wire_name(&engine.id()),
        cache_engine_label: engine.label(),
        host_policy: CloudHostPolicy {
            entra_suffixes: profile.entra_allowed_host_suffixes(),
            azure_resource_type: profile.azure_discovery().map(|azure| azure.resource_type),
        },
        host: host.into(),
        database: database.map(str::to_string),
    }
}
