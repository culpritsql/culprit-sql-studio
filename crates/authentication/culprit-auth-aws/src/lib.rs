//! Amazon RDS through the AWS CLI: IAM authentication tokens and the RDS certificate authorities, so no database secret is
//! stored and IAM tokens only travel over verified TLS.

mod access_keys;
#[cfg(test)]
#[path = "../../../../tests/support/http.rs"]
mod http_fixture;
mod native;
use access_keys::CachedKeys;
use culprit_auth::CommandRunner;
pub use native::NativeAccessKeys;
use std::sync::Arc;

use culprit_model::{Error, ErrorCode, Profile, Result, authentication_endpoint::aws_iam_host_allowed, t};
use serde::{Deserialize, Serialize};

pub const PROFILE_KIND: &str = "aws";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsProfile {
    #[serde(default)]
    pub profile: Option<String>,
}

impl AwsProfile {
    pub fn new(profile: Option<String>) -> Self {
        Self { profile }
    }

    pub fn into_profile(self) -> culprit_auth::CredentialProfile {
        let mut options = serde_json::Map::new();
        options.insert("profile".into(), serde_json::to_value(self.profile).expect("profile option serializes"));
        culprit_auth::CredentialProfile::new(culprit_auth::CredentialProfileKind::from_static(PROFILE_KIND), options)
    }
}

/// Registers the `"aws"` credential profile kind with a host's `CredentialProfileRegistry`.
pub struct AwsProfileProvider {
    runner: Arc<dyn CommandRunner>,
    native_access_keys: bool,
}

impl AwsProfileProvider {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner, native_access_keys: false }
    }

    /// Use ambient AWS access keys for unnamed collector profiles while preserving CLI resolution for named profiles.
    pub fn for_collector(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner, native_access_keys: true }
    }
}

impl culprit_auth::CredentialProfileProvider for AwsProfileProvider {
    fn kind(&self) -> culprit_auth::CredentialProfileKind {
        culprit_auth::CredentialProfileKind::from_static(PROFILE_KIND)
    }

    fn configure(
        &self,
        options: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<culprit_auth::ConfiguredProvider> {
        let parsed: AwsProfile = serde_json::from_value(serde_json::Value::Object(options.clone()))
            .map_err(|_| Error::invalid(t!("engine.credentials.invalid_profile")))?;
        let database = Arc::new(AwsCli::with_profile(self.runner.clone(), parsed.profile.clone())?);
        let access_keys: Arc<dyn culprit_auth::AccessKeyProvider> =
            if self.native_access_keys && parsed.profile.is_none() {
                Arc::new(NativeAccessKeys::default())
            } else {
                database.clone()
            };
        Ok(culprit_auth::ConfiguredProvider::new(self.kind()).with_access_keys(access_keys).with_database(database))
    }
}

fn authentication_policy(profile: &Profile) -> Result<&culprit_model::profile::ConnectionAuthentication> {
    profile
        .connection
        .authentication
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("engine.aws.iam_unsupported", engine = profile.label())))
}

/// Amazon's public CA bundle for RDS and Aurora endpoints (truststore.pki.rds.amazonaws.com/global/global-bundle.pem).
const RDS_CA_BUNDLE: &[u8] = include_bytes!("../certs/rds-global-bundle.pem");

/// What to do when the AWS CLI isn't signed in.
pub fn sign_in_hint() -> String {
    t!("engine.aws.sign_in_hint")
}

/// How to install the AWS CLI on this platform.
fn install_hint() -> String {
    if cfg!(target_os = "macos") {
        t!("engine.aws.install_hint.macos")
    } else if cfg!(windows) {
        t!("engine.aws.install_hint.windows")
    } else {
        t!("engine.aws.install_hint.linux")
    }
}

pub struct AwsCli {
    runner: Arc<dyn CommandRunner>,
    profile: Option<String>,
    credentials: tokio::sync::Mutex<Option<CachedKeys>>,
}
impl AwsCli {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner, profile: None, credentials: tokio::sync::Mutex::new(None) }
    }
    pub fn with_profile(runner: Arc<dyn CommandRunner>, profile: Option<String>) -> Result<Self> {
        if profile.as_ref().is_some_and(|profile| {
            profile.is_empty()
                || profile.len() > 128
                || !profile.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        }) {
            return Err(Error::invalid(t!("engine.credentials.invalid_profile")));
        }
        Ok(Self { profile, ..Self::new(runner) })
    }
    /// Run the AWS CLI and return stdout, distinguishing a missing executable from a failed command.
    pub async fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        let mut arguments = args.to_vec();
        if let Some(profile) = &self.profile {
            arguments.extend(["--profile", profile]);
        }
        let output =
            self.runner.output(&arguments, &[("AWS_PAGER", ""), ("AWS_CLI_AUTO_PROMPT", "off")]).await.map_err(
                |error| {
                    if error.code == ErrorCode::NotFound {
                        Error::new(ErrorCode::AuthFailed, t!("engine.aws.cli_missing")).with_hint(install_hint())
                    } else {
                        error
                    }
                },
            )?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let status = culprit_auth::command_failure_status(output.status);
        Err(Error::new(ErrorCode::QueryFailed, culprit_model::message!("engine.aws.cli_failed", status = status)))
    }
}

pub use culprit_model::authentication_endpoint::{aws_region_valid as valid_region, region_from_host, region_short};

pub fn rds_ca_bundle() -> &'static [u8] {
    RDS_CA_BUNDLE
}
impl AwsCli {
    /// A 15-minute RDS IAM authentication token for `user` on `host`, refused unless `host` is an RDS endpoint.
    pub async fn iam_token(
        &self,
        engine: culprit_model::ResolvedEngine,
        host: &str,
        port: u16,
        user: &str,
        region: &str,
    ) -> Result<culprit_model::Secret> {
        self.iam_token_for_profile(host, port, user, region, engine.spec()).await
    }

    async fn iam_token_for_profile(
        &self,
        host: &str,
        port: u16,
        user: &str,
        region: &str,
        profile: &Profile,
    ) -> Result<culprit_model::Secret> {
        let policy = authentication_policy(profile)?;
        if let Some(refusal) = &policy.aws_iam_token_refusal {
            let error = Error::new(ErrorCode::Unsupported, culprit_model::i18n::t(refusal.message, &[]));
            return Err(match refusal.hint {
                Some(hint) => error.with_hint(culprit_model::i18n::t(hint, &[])),
                None => error,
            });
        }
        if !policy.aws_iam_token_supported {
            return Err(Error::new(ErrorCode::Unsupported, t!("engine.aws.iam_unsupported", engine = profile.label())));
        }
        if !aws_iam_host_allowed(host) {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("engine.aws.iam_host_refused", host = host))
                .with_hint(t!("engine.aws.iam_host_refused_hint")));
        }
        if !valid_region(region) {
            return Err(Error::invalid(t!("engine.aws.bad_region", region = region)));
        }
        let port = port.to_string();
        let stdout = self
            .run(&[
                "rds",
                "generate-db-auth-token",
                "--hostname",
                host,
                "--port",
                &port,
                "--username",
                user,
                "--region",
                region,
                "--output",
                "text",
            ])
            .await
            .map_err(|error| {
                if error.hint.is_none() && error.code == ErrorCode::QueryFailed {
                    error.with_hint(sign_in_hint())
                } else {
                    error
                }
            })?;
        let token = String::from_utf8_lossy(&stdout).trim().to_string();
        if token.is_empty() {
            return Err(Error::new(ErrorCode::AuthFailed, t!("engine.aws.empty_token")).with_hint(sign_in_hint()));
        }
        Ok(token.into())
    }

    async fn database_token_for_profile(
        &self,
        request: culprit_auth::DatabaseTokenRequest<'_>,
        profile: &Profile,
    ) -> Result<culprit_auth::DatabaseCredential> {
        let user = request
            .username
            .map(str::to_string)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| Error::invalid(t!("engine.connection.iam_needs_user")))?;
        if let Some(key) = authentication_policy(profile)?.aws_iam_connection_refusal {
            return Err(Error::invalid(culprit_model::i18n::t(key, &[])));
        }
        let port = request.port.or_else(|| profile.default_port()).unwrap_or(0);
        let region =
            request.region.map(str::to_string).or_else(|| region_from_host(request.host)).ok_or_else(|| {
                Error::invalid(t!("engine.connection.unknown_region"))
                    .with_hint(t!("engine.connection.unknown_region_hint"))
            })?;

        let token = self.iam_token_for_profile(request.host, port, &user, &region, profile).await?;
        Ok(culprit_auth::DatabaseCredential { token, username: Some(user) })
    }
}

#[async_trait::async_trait]
impl culprit_auth::DatabaseTokenProvider for AwsCli {
    fn auth_kind(&self) -> culprit_auth::AuthKind {
        culprit_auth::AuthKind::AWS_IAM
    }
    async fn database_token(
        &self,
        request: culprit_auth::DatabaseTokenRequest<'_>,
    ) -> Result<culprit_auth::DatabaseCredential> {
        let profile = request.engine.spec();
        self.database_token_for_profile(request, profile).await
    }
}

#[async_trait::async_trait]
impl culprit_auth::DatabaseAuthentication for AwsCli {
    fn auth_kind(&self) -> culprit_auth::AuthKind {
        culprit_auth::AuthKind::AWS_IAM
    }
    async fn credential(
        &self,
        input: culprit_auth::AuthenticationInput<'_>,
        _: &dyn culprit_auth::SecretStore,
    ) -> Result<culprit_auth::DatabaseCredential> {
        culprit_auth::DatabaseTokenProvider::database_token(self, input.request).await
    }
}

#[async_trait::async_trait]
impl culprit_auth::CommandClient for AwsCli {
    async fn run(&self, arguments: &[&str]) -> Result<Vec<u8>> {
        AwsCli::run(self, arguments).await.map_err(|error| {
            if error.hint.is_none() && error.code == ErrorCode::QueryFailed {
                error.with_hint(sign_in_hint())
            } else {
                error
            }
        })
    }
}

#[cfg(test)]
mod tests {
    fn exit_status(code: i32) -> std::process::ExitStatus {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        #[cfg(unix)]
        let code = code << 8;
        #[cfg(windows)]
        let code = code.try_into().unwrap();
        std::process::ExitStatus::from_raw(code)
    }

    use super::{
        AwsCli, AwsProfile, AwsProfileProvider, CommandRunner, ErrorCode, PROFILE_KIND, RDS_CA_BUNDLE, Result,
        region_from_host, region_short, valid_region,
    };
    use std::sync::Arc;
    mod engine_ids {
        use culprit_model::EngineId;

        pub const MSSQL: EngineId = EngineId::from_static("mssql");
        pub const POSTGRES: EngineId = EngineId::from_static("postgres");
    }
    struct NoCommands;
    #[async_trait::async_trait]
    impl CommandRunner for NoCommands {
        async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
            panic!("unexpected native command")
        }
    }
    fn cli() -> AwsCli {
        AwsCli::new(Arc::new(NoCommands))
    }

    struct FailedCommand(i32, &'static str);

    #[async_trait::async_trait]
    impl CommandRunner for FailedCommand {
        async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
            Ok(std::process::Output {
                status: exit_status(self.0),
                stdout: b"private-stdout-canary".to_vec(),
                stderr: format!("{} private-stderr-canary", self.1).into_bytes(),
            })
        }
    }

    #[tokio::test]
    async fn subprocess_failure_retains_the_exit_code_and_discards_both_streams() {
        for code in [1, 253, 254, 255] {
            for stderr in ["NoCredentials", "AccessDenied", ""] {
                let error =
                    AwsCli::new(Arc::new(FailedCommand(code, stderr))).run(&["fake-command"]).await.unwrap_err();
                assert_eq!(error.code, ErrorCode::QueryFailed);
                assert_eq!(error.message, format!("AWS CLI call failed (exit code {code})"));
                assert!(error.hint.is_none());
                assert!(!format!("{error:?}").contains("canary"));
                assert!(!serde_json::to_string(&error).unwrap().contains("canary"));
            }
        }
    }

    #[tokio::test]
    async fn cloud_and_iam_cli_failures_include_sign_in_hint_without_leaking_streams() {
        use culprit_auth::CommandClient;
        let client = AwsCli::new(Arc::new(FailedCommand(255, "Unable to locate credentials")));
        let discovery_err = CommandClient::run(&client, &["sts", "get-caller-identity"]).await.unwrap_err();
        assert_eq!(discovery_err.code, ErrorCode::QueryFailed);
        assert_eq!(discovery_err.message, "AWS CLI call failed (exit code 255)");
        assert_eq!(discovery_err.hint.as_deref(), Some(super::sign_in_hint().as_str()));
        assert!(!format!("{discovery_err:?}").contains("canary"));

        let token_err = client
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                "shop.abc.us-east-1.rds.amazonaws.com",
                5432,
                "app",
                "us-east-1",
            )
            .await
            .err()
            .expect("IAM token CLI failure");
        assert_eq!(token_err.code, ErrorCode::QueryFailed);
        assert_eq!(token_err.message, "AWS CLI call failed (exit code 255)");
        assert_eq!(token_err.hint.as_deref(), Some(super::sign_in_hint().as_str()));
        assert!(!format!("{token_err:?}").contains("canary"));
    }

    #[derive(Default)]
    struct SignedRequest(std::sync::Mutex<Vec<Vec<String>>>);
    #[async_trait::async_trait]
    impl CommandRunner for SignedRequest {
        async fn output(&self, arguments: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
            self.0.lock().unwrap().push(arguments.iter().map(|arg| arg.to_string()).collect());
            #[cfg(unix)]
            let status = {
                use std::os::unix::process::ExitStatusExt;
                std::process::ExitStatus::from_raw(0)
            };
            #[cfg(windows)]
            let status = {
                use std::os::windows::process::ExitStatusExt;
                std::process::ExitStatus::from_raw(0)
            };
            Ok(std::process::Output { status, stdout: b"owned-iam-token\n".to_vec(), stderr: vec![] })
        }
    }
    #[tokio::test]
    async fn shared_database_token_interface_preserves_iam_username_port_and_region() {
        use culprit_auth::{DatabaseTokenProvider, DatabaseTokenRequest};
        let commands = Arc::new(SignedRequest::default());
        let provider = AwsCli::new(commands.clone());
        assert_eq!(provider.auth_kind(), culprit_model::AuthKind::AWS_IAM);
        let credential = provider
            .database_token(DatabaseTokenRequest {
                engine: culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                host: "shop.abc.us-east-1.rds.amazonaws.com",
                port: Some(6432),
                username: Some("app"),
                region: Some("eu-central-1"),
            })
            .await
            .unwrap();
        assert_eq!(credential.token.expose_secret(), "owned-iam-token");
        assert_eq!(credential.username.as_deref(), Some("app"));
        let requests = commands.0.lock().unwrap();
        for pair in [["--port", "6432"], ["--username", "app"], ["--region", "eu-central-1"]] {
            assert!(requests[0].windows(2).any(|arguments| arguments == pair));
        }
    }

    #[test]
    fn regions_from_rds_hosts() {
        assert_eq!(region_from_host("shop.abc123.us-east-1.rds.amazonaws.com").as_deref(), Some("us-east-1"));
        assert_eq!(
            region_from_host("shop.cluster-ro-x.eu-central-1.rds.amazonaws.com").as_deref(),
            Some("eu-central-1")
        );
        assert_eq!(region_from_host("shop.abc.cn-north-1.rds.amazonaws.com.cn").as_deref(), Some("cn-north-1"));
        assert_eq!(region_from_host("localhost"), None);
        assert!(valid_region("us-gov-west-1"));
        assert!(!valid_region("us-east-1; rm -rf"));
    }

    #[test]
    fn short_region_codes() {
        assert_eq!(region_short("us-east-1"), "use1");
        assert_eq!(region_short("eu-central-1"), "euc1");
        assert_eq!(region_short("ap-southeast-2"), "apse2");
        assert_eq!(region_short("us-gov-west-1"), "usgw1");
    }

    #[tokio::test]
    async fn iam_tokens_are_refused_before_calling_aws() {
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                "collector.attacker.example",
                5432,
                "app",
                "us-east-1",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap(),
                "shop.abc.us-east-1.rds.amazonaws.com",
                1433,
                "app",
                "us-east-1",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(e.code, ErrorCode::Unsupported);
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                "shop.abc.us-east-1.rds.amazonaws.com",
                5432,
                "app",
                "x; y",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(e.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn bundled_rds_authorities_are_pem() {
        let text = String::from_utf8_lossy(RDS_CA_BUNDLE);
        assert!(text.matches("BEGIN CERTIFICATE").count() > 10);
    }

    #[tokio::test]
    async fn iam_tokens_refused_before_the_cli_say_why_in_english() {
        let host = "shop.abc123.us-east-1.rds.amazonaws.com";
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap(),
                host,
                1433,
                "app",
                "us-east-1",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(e.message, "Amazon RDS for SQL Server does not support IAM database authentication");
        assert_eq!(e.hint.as_deref(), Some("Use password authentication for this connection"));
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                "db.example.com",
                5432,
                "app",
                "us-east-1",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(
            e.message,
            "Refusing to send an AWS IAM token to 'db.example.com', which is not an Amazon RDS endpoint"
        );
        assert_eq!(
            e.hint.as_deref(),
            Some(
                "IAM database authentication only works with *.rds.amazonaws.com hosts; use password authentication for \
                 other servers"
            )
        );
        let e = cli()
            .iam_token(
                culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap(),
                host,
                5432,
                "app",
                "nowhere",
            )
            .await
            .err()
            .expect("IAM token refused");
        assert_eq!(e.message, "'nowhere' is not an AWS region");
    }

    #[test]
    fn aws_profile_provider_declares_capabilities_and_validates_without_running_cli() {
        use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialProfileRegistry, CredentialResolver};
        use std::collections::BTreeMap;

        for collector in [false, true] {
            let mut registry = CredentialProfileRegistry::default();
            let provider = if collector {
                AwsProfileProvider::for_collector(Arc::new(NoCommands))
            } else {
                AwsProfileProvider::new(Arc::new(NoCommands))
            };
            registry.register(Arc::new(provider)).unwrap();

            let profiles = BTreeMap::from([
                ("aws-default".into(), AwsProfile::new(None).into_profile()),
                ("aws-named".into(), AwsProfile::new(Some("ops-readonly".into())).into_profile()),
            ]);
            let configured = ConfiguredCredentials::with_providers(&profiles, &registry).unwrap();
            for name in ["aws-default", "aws-named"] {
                assert_eq!(configured.owner_kind(name).unwrap(), PROFILE_KIND);
                assert!(configured.access_keys(name).is_ok());
                assert!(configured.database(name).is_ok());
                assert!(configured.bearer(name).is_err());
                assert!(configured.validate_password(name).is_err());
                assert!(configured.validate_secret(name).is_err());
            }

            let bad_name = BTreeMap::from([("bad".into(), AwsProfile::new(Some("bad/profile".into())).into_profile())]);
            assert!(ConfiguredCredentials::with_providers(&bad_name, &registry).is_err());

            let unknown_field: CredentialProfile =
                serde_json::from_value(serde_json::json!({"kind": "aws", "profile": null, "extra": true})).unwrap();
            let with_extra = BTreeMap::from([("bad".into(), unknown_field)]);
            assert!(ConfiguredCredentials::with_providers(&with_extra, &registry).is_err());
        }
    }
}
