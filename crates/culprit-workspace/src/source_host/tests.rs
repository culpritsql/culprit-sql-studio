use super::*;
use crate::{
    NewConnection,
    recovery_config::{RecoveryConfig, RecoveryOptions},
};
use culprit_auth_azure::{AzureProfile, IdentityConfig};
use culprit_blob_azure::AzureBlobConfig;
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{AuthKind, Environment};
use culprit_native_collector::collector::{
    health::CollectorHealth,
    outbox::Outbox,
    service::{ServiceReporter, SourceNotice},
};
use culprit_native_collector::collector_service::{SourceMode, config::*, test_support::*};
use culprit_protocol::{
    CollectionBudget, OutboxLimits,
    collector_fleet::{ActivityPolicy, MonitoringPolicy},
};
use culprit_protocol::{DeliveryEntry, FleetCollectionEvent, FleetSummary, MonitoringEnrollmentSummary};
use culprit_store_adx::write::{AdxDeliveryConfig, AdxDeliveryTransport};
use std::sync::atomic::{AtomicUsize, Ordering};

fn config(root: &Path) -> CollectorConfig {
    let config = config_without_connection(root);
    Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "Server=never-contact.invalid;Database=fixture;Authentication=Active Directory Default".into(),
            environment: Environment::Development,
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            database: None,
            user: None,
            password: None,
            password_env: None,
            auth: Some(AuthKind::ENTRA),
            security: None,
            ssh: None,
        })
        .unwrap();
    config
}

fn config_without_connection(root: &Path) -> CollectorConfig {
    CollectorConfig {
        pipeline: "test-pipeline".into(),
        shard: "alpha".into(),
        workspace: root.join("workspace"),
        state: root.join("runtime"),
        inventory: FleetInventory {
            targets: vec![FleetTarget {
                id: "fixture".into(),
                subject: culprit_protocol::CollectionSubject::Database,
                connection: "fixture".into(),
                shard: "alpha".into(),
                admission_group: "pool".into(),
                schedules: vec![FleetSchedule {
                    id: "activity".into(),
                    every_seconds: 60,
                    jitter_seconds: 0,
                    collection: ScheduledCollection::Activity { policy: ActivityPolicy::default() },
                    budget: CollectionBudget::default(),
                }],
            }],
        },
        monitoring: MonitoringPolicy::Explicit,
        file_feeds: vec![],
        source_credentials: [("fixture".into(), "source".into())].into(),
        credentials: [
            ("source", None),
            ("recovery", Some("11111111-1111-1111-1111-111111111111")),
            ("analytics", Some("22222222-2222-2222-2222-222222222222")),
        ]
        .into_iter()
        .map(|(name, client_id)| {
            (
                name.into(),
                AzureProfile::new(IdentityConfig::ManagedIdentity { client_id: client_id.map(str::to_string) })
                    .into_profile(),
            )
        })
        .collect(),
        recovery: RecoveryConfig {
            provider: "azure-blob".into(),
            credential: "recovery".into(),
            options: RecoveryOptions::from_entries([
                ("account", "nevercontact"),
                ("container", "recovery"),
                ("prefix", "test/alpha"),
            ])
            .unwrap(),
        },
        target: TargetConfig::Adx(culprit_store_adx::write::WriteOptions {
            credential: "analytics".into(),
            query: culprit_store_adx::client::AdxConfig {
                endpoint: "https://never-contact.westeurope.kusto.windows.net".into(),
                database: "test".into(),
            },
            delivery: AdxDeliveryConfig {
                credential: "analytics".into(),
                transport: AdxDeliveryTransport::EventGrid {
                    ready: AzureBlobConfig {
                        account: "nevercontact".into(),
                        container: "ready".into(),
                        prefix: "test/alpha".into(),
                    },
                },
                batching_window_seconds: None,
            },
        }),
        limits: OutboxLimits::default(),
        health_listen: "127.0.0.1:9098".parse().unwrap(),
    }
}

#[test]
fn offline_validation_configures_all_adapters_without_tokens_connections_or_runtime_files() {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path());
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())).validate(&config).unwrap();
    let adapters = ConfiguredAdapters::new(
        &config,
        SourceMode::Collect,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap();
    let policy = delivery_policy(adapters.destination.as_ref());
    let looks = (policy.visibility_delay_ms, policy.visibility_expected_ms, policy.visibility_timeout_ms);
    assert_eq!(looks, (60_000, Some(310_000), Some(360_000)));
    assert!(!config.state.exists());
    assert!(!config.workspace.join("source-admission").exists());
    let path = root.path().join("collector.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .validate(&CollectorConfig::from_file(&path).unwrap())
        .unwrap();
    assert!(!config.state.exists());
}

#[test]
fn delivery_looks_for_its_rows_as_often_as_the_destination_says() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("the fixture delivers to ADX")
    };
    delivery.batching_window_seconds = Some(30);
    let runtime = CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let adapters = ConfiguredAdapters::new(&config, SourceMode::Collect, &runtime).unwrap();
    let policy = delivery_policy(adapters.destination.as_ref());
    let looks = (policy.visibility_delay_ms, policy.visibility_expected_ms, policy.visibility_timeout_ms);
    assert_eq!(looks, (30_000, Some(40_000), Some(360_000)));
}

#[test]
#[cfg(feature = "mssql")]
fn offline_standard_preview_matches_builtin_enrollment_without_installing_source_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.inventory.targets[0].schedules.clear();
    config.monitoring = MonitoringPolicy::default();
    // Chart volumes start with a declarative connection file only.
    let workspace = root.path().join("declared");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::copy(config.workspace.join("connections.toml"), workspace.join("connections.toml")).unwrap();
    config.workspace = workspace;
    let runtime = CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let preview = runtime.validate(&config).unwrap();
    assert_eq!(preview.assigned_targets, 1);
    assert_eq!(preview.explicit_schedules, 0);
    for recipe in ["mssql.activity", "mssql.deadlock-history"] {
        let schedule = preview.automatic.iter().find(|schedule| schedule.recipe_id == recipe).unwrap();
        assert_eq!(schedule.every_seconds, culprit_protocol::collector_fleet::MIN_ACTIVITY_POLL_SECONDS);
    }
    let history = preview.automatic.iter().find(|schedule| schedule.recipe_id == "mssql.query-history").unwrap();
    assert_eq!(history.every_seconds, 120);
    assert!(
        preview
            .automatic
            .iter()
            .filter(|schedule| !matches!(
                schedule.recipe_id.as_str(),
                "mssql.activity" | "mssql.deadlock-history" | "mssql.query-history"
            ))
            .all(|schedule| schedule.every_seconds >= 300)
    );
    assert_eq!(std::fs::read_dir(&config.workspace).unwrap().count(), 1);
    assert!(!config.state.exists());
    assert!(!serde_json::to_string(&preview).unwrap().contains("never-contact"));

    let configured = ConfiguredAdapters::new(&config, SourceMode::Collect, &runtime).unwrap();
    let enrolled = Enrollment::resolve(&configured.host, &config).unwrap();
    assert_eq!(preview.automatic, enrolled.summary.automatic);
    assert_eq!(preview.gaps, enrolled.summary.gaps);
}

#[test]
fn omitted_adx_transport_selects_queued_delivery_without_a_ready_container() {
    let root = tempfile::tempdir().unwrap();
    let mut value = serde_json::to_value(config(root.path())).unwrap();
    value["target"]["delivery"] = serde_json::json!({"credential":"analytics"});
    let config: CollectorConfig = serde_json::from_value(value.clone()).unwrap();
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &config.target else {
        panic!("ADX fixture")
    };
    assert!(matches!(delivery.transport, AdxDeliveryTransport::Queued { endpoint: None }));
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())).validate(&config).unwrap();
    assert!(!config.state.exists());
    value["target"]["delivery"]["transport"] =
        serde_json::json!({"kind":"queued","endpoint":"http://unsafe.kusto.windows.net"});
    let invalid: CollectorConfig = serde_json::from_value(value).unwrap();
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&invalid)
            .is_err()
    );
}

struct NoObjectWork;
#[async_trait::async_trait]
impl culprit_evidence::delivery::object_store::transport::ObjectReadTransport for NoObjectWork {
    async fn get(&self, _: &str) -> Result<Option<culprit_evidence::delivery::object_store::transport::ObjectRead>> {
        panic!("offline object read")
    }
}
#[async_trait::async_trait]
impl culprit_evidence::delivery::object_store::transport::ObjectTransport for NoObjectWork {
    async fn put(
        &self,
        _: &str,
        _: Vec<u8>,
        _: culprit_evidence::delivery::object_store::transport::WriteCondition<'_>,
    ) -> Result<culprit_evidence::delivery::object_store::transport::ObjectWrite> {
        panic!("offline object write")
    }
    async fn put_file(
        &self,
        _: &str,
        _: culprit_evidence::delivery::object_store::transport::FileUpload,
    ) -> Result<culprit_evidence::delivery::object_store::transport::ObjectWrite> {
        panic!("offline object upload")
    }
}
struct ExternalRecovery {
    transport: Arc<dyn culprit_evidence::delivery::object_store::transport::ObjectTransport>,
    configurations: AtomicUsize,
}
impl ExternalRecovery {
    fn new(transport: impl culprit_evidence::delivery::object_store::transport::ObjectTransport + 'static) -> Self {
        Self { transport: Arc::new(transport), configurations: AtomicUsize::new(0) }
    }
}
impl culprit_evidence::delivery::object_store::provider::RecoveryProvider for ExternalRecovery {
    fn name(&self) -> &str {
        "external"
    }
    fn configure(
        &self,
        options: &serde_json::Value,
        profile: &str,
        _: &dyn culprit_auth::CredentialResolver,
    ) -> Result<culprit_evidence::delivery::object_store::provider::RecoveryTarget> {
        assert_eq!(profile, "external-profile");
        assert_eq!(options["namespace"], "foreign");
        self.configurations.fetch_add(1, Ordering::SeqCst);
        Ok(culprit_evidence::delivery::object_store::provider::RecoveryTarget {
            transport: self.transport.clone(),
            access_scope: "external:foreign".into(),
        })
    }
}
fn external_config(root: &Path) -> CollectorConfig {
    let mut config = config(root);
    config.recovery = RecoveryConfig {
        provider: "external".into(),
        options: RecoveryOptions::from_entries([("namespace", "foreign")]).unwrap(),
        credential: "external-profile".into(),
    };
    config
}

#[test]
fn recovery_plugins_use_the_same_runtime_registration_without_builtin_configuration_or_io() {
    let root = tempfile::tempdir().unwrap();
    let config = external_config(root.path());
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(Arc::new(ExternalRecovery::new(NoObjectWork)))
        .unwrap();
    runtime.validate(&config).unwrap();
    assert!(runtime.with_recovery_provider(Arc::new(ExternalRecovery::new(NoObjectWork))).is_err());
    assert!(!config.state.exists());
}

#[tokio::test]
async fn startup_opens_the_validated_recovery_transport_once_before_source_activation() {
    struct NoWork;
    impl ServiceReporter for NoWork {
        fn source_notice(&self, _: &SourceNotice) -> Result<()> {
            panic!("source work before recovery")
        }
        fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
            panic!("collection before recovery")
        }
        fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
            panic!("delivery before recovery")
        }
    }
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    // The target cannot be activated. The missing recovery root must still fail first.
    config.workspace = root.path().join("no-source");
    let recovery = Arc::new(ExternalRecovery::new(culprit_evidence::analytical::test_support::Blobs::default()));
    let runtime = CollectorRuntime::empty(Arc::new(culprit_portable_roster::builtin_roster()))
        .with_recovery_provider(recovery.clone())
        .unwrap();
    let cancellation = CancellationToken::new();
    let service = runtime.run(&config, SourceMode::Collect, &cancellation, Some(1), &NoWork);
    let bytes = std::mem::size_of_val(&service);
    assert!(bytes <= 32 * 1024, "collector service future is {bytes} bytes");
    let error = service.await.unwrap_err();
    assert_eq!(error.detail, DeliveryProblem::NotReady.error().detail);
    assert_eq!(recovery.configurations.load(Ordering::SeqCst), 1);
    assert!(!config.state.exists());
}

#[cfg(feature = "auth-aws")]
#[test]
fn one_fleet_can_bind_azure_and_aws_sources_to_distinct_credential_profiles_offline() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let workspace =
        Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(NewConnection {
            name: "rds".into(),
            input: "postgres://app@fixture.abc.eu-central-1.rds.amazonaws.com/shop".into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            auth: Some(AuthKind::AWS_IAM),
            ..Default::default()
        })
        .unwrap();
    let mut target = config.inventory.targets[0].clone();
    target.id = "rds-database".into();
    target.connection = "rds".into();
    target.admission_group = "rds".into();
    config.inventory.targets.push(target);
    config
        .credentials
        .insert("aws-source".into(), culprit_auth_aws::AwsProfile::new(Some("fixture-aws".into())).into_profile());
    config.source_credentials.insert("rds".into(), "aws-source".into());
    let configured = ConfiguredAdapters::new(
        &config,
        SourceMode::Collect,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap();
    assert_eq!(configured.host.tokens_for("fixture").unwrap().auth_kind(), AuthKind::ENTRA);
    assert_eq!(configured.host.tokens_for("rds").unwrap().auth_kind(), AuthKind::AWS_IAM);
    assert!(!config.state.exists());
}

#[cfg(all(feature = "auth-aws", feature = "recovery-s3"))]
#[tokio::test]
async fn collector_recovery_signs_s3_requests_with_ambient_keys_without_the_aws_cli() {
    use crate::http_fixture;
    use std::{io::Write, net::TcpListener, time::Duration};

    const CHILD: &str = "CULPRIT_TEST_NATIVE_AWS_RECOVERY";
    if std::env::var_os(CHILD).is_none() {
        let bin = tempfile::tempdir().unwrap();
        // Override system discovery paths so a developer's installed CLI cannot make this regression pass.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cli = bin.path().join("aws");
            std::fs::write(&cli, "#!/bin/sh\nexit 91\n").unwrap();
            std::fs::set_permissions(cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        std::fs::write(bin.path().join("aws.cmd"), "@exit /b 91\r\n").unwrap();
        let mut command = culprit_process::fixture::test_process_command(
            "source_host::tests::collector_recovery_signs_s3_requests_with_ambient_keys_without_the_aws_cli",
        );
        command
            .env(CHILD, "1")
            .env("PATH", bin.path())
            .env("AWS_ACCESS_KEY_ID", "fixture-key")
            .env("AWS_SECRET_ACCESS_KEY", "fixture-secret")
            .env("AWS_SESSION_TOKEN", "fixture-session")
            .env_remove("AWS_CREDENTIAL_EXPIRATION")
            .env("AWS_EC2_METADATA_DISABLED", "true");
        let output = culprit_process::run_output_within(command, Duration::from_secs(30)).await.unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "collector recovery did not complete with the failing CLI fixture"
        );
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.credentials.insert("recovery".into(), culprit_auth_aws::AwsProfile::new(None).into_profile());
    config.recovery = RecoveryConfig {
        provider: "s3".into(),
        credential: "recovery".into(),
        options: RecoveryOptions::from_entries([
            ("bucket", "fixture-bucket"),
            ("prefix", "test/alpha"),
            ("region", "us-east-1"),
            ("endpoint", endpoint.as_str()),
        ])
        .unwrap(),
    };
    let configured = ConfiguredAdapters::new(
        &config,
        SourceMode::DeliveryOnly,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap_or_else(|_| panic!("could not configure the local S3 fixture"));

    let listener = tokio::net::TcpListener::from_std({
        listener.set_nonblocking(true).unwrap();
        listener
    })
    .unwrap();
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        tokio::task::spawn_blocking(move || {
            let mut socket = socket.into_std().unwrap();
            socket.set_nonblocking(false).unwrap();
            let request = culprit_model::Secret::new(
                http_fixture::request(&mut socket).unwrap_or_else(|_| panic!("could not capture the local S3 request")),
            );
            socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            let request = std::str::from_utf8(request.expose_secret())
                .unwrap_or_else(|_| panic!("local S3 request was not UTF-8"));
            let normalized = culprit_model::Secret::new(request.to_ascii_lowercase());
            assert!(
                normalized.expose_secret().contains("authorization: aws4-hmac-sha256 credential=fixture-key/"),
                "local S3 request lacked the fixture signing identity"
            );
            assert!(
                normalized.expose_secret().contains("x-amz-security-token: fixture-session\r\n"),
                "local S3 request lacked the fixture session token"
            );
        })
        .await
        .unwrap();
    };
    let get = async {
        assert!(
            configured.recovery.get("manifest.json").await.is_ok_and(|result| result.is_none()),
            "local S3 returned an unexpected recovery result"
        );
    };
    tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(server, get) }).await.unwrap();
}

#[test]
fn invalid_routes_overlapping_state_and_unknown_configuration_fields_are_refused_offline() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { query, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    query.endpoint = "https://untrusted.invalid".into();
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { query, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    query.endpoint = "https://never-contact.westeurope.kusto.windows.net".into();
    config.state = config.workspace.join("runtime");
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    config.state = root.path().join("runtime");
    let mut value = serde_json::to_value(&config).unwrap();
    value["target"]["kind"] = serde_json::json!("unregistered-destination");
    assert!(serde_json::from_value::<CollectorConfig>(value).is_err());
    let mut value = serde_json::to_value(&config).unwrap();
    value["silently_ignored_safety_option"] = serde_json::json!(true);
    assert!(serde_json::from_value::<CollectorConfig>(value).is_err());
    assert!(!config.state.exists());
}

#[test]
fn missing_unattended_source_authentication_and_identical_native_and_ready_namespaces_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    let storage: AzureBlobConfig = serde_json::from_value(config.recovery.options.to_json_value()).unwrap();
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    let AdxDeliveryTransport::EventGrid { ready } = &mut delivery.transport else { panic!("Event Grid fixture") };
    *ready = storage.clone();
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    let AdxDeliveryTransport::EventGrid { ready } = &mut delivery.transport else { panic!("Event Grid fixture") };
    ready.container = "ready".into();
    config.inventory.targets[0].connection = "not-saved".into();
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    assert!(!config.state.exists());
}

#[test]
fn delivery_only_configuration_needs_no_saved_source_or_native_admission_journal() {
    let root = tempfile::tempdir().unwrap();
    let config = config(root.path());
    std::fs::remove_dir_all(&config.workspace).unwrap();
    ConfiguredAdapters::new(
        &config,
        SourceMode::DeliveryOnly,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap();
    assert!(!config.workspace.exists());
    assert!(!config.state.exists());
    assert!(
        ConfiguredAdapters::new(
            &config,
            SourceMode::Collect,
            &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        )
        .is_err()
    );
}

#[test]
fn an_unexportable_source_budget_is_rejected_before_any_source_work_or_runtime_state() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.inventory.targets[0].schedules[0].budget.page_rows = 10_000;
    config.inventory.targets[0].schedules[0].budget.max_pages = 100;
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err()
    );
    assert!(!config.state.exists());
    assert!(!config.workspace.join("source-admission").exists());
}

#[test]
fn role_profiles_are_independent_and_delivery_only_does_not_resolve_source_credentials() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.source_credentials.insert("fixture".into(), "not-configured-source".into());
    assert!(
        ConfiguredAdapters::new(
            &config,
            SourceMode::Collect,
            &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        )
        .is_err()
    );
    ConfiguredAdapters::new(
        &config,
        SourceMode::DeliveryOnly,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap();
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { credential, .. }) = &mut config.target else {
        panic!("ADX fixture")
    };
    *credential = "not-configured-analytics".into();
    assert!(
        ConfiguredAdapters::new(
            &config,
            SourceMode::DeliveryOnly,
            &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        )
        .is_err()
    );
}
#[cfg(feature = "store-clickhouse")]
#[test]
fn clickhouse_configuration_uses_its_password_profile_without_acquiring_it_offline() {
    let root = tempfile::tempdir().unwrap();
    let mut config = config(root.path());
    config.credentials.insert(
        "warehouse".into(),
        culprit_auth::CredentialProfile::password_environment(
            "fixture",
            "CULPRIT_UNSET_WAREHOUSE_FIXTURE_PASSWORD_6D7B",
        ),
    );
    config.target = TargetConfig::ClickHouse(culprit_store_clickhouse::write::WriteOptions {
        query: culprit_store_clickhouse::client::ClickHouseConfig {
            endpoint: "https://never-contact.example".into(),
            database: "fixture".into(),
        },
        credential: "warehouse".into(),
        write: Default::default(),
    });
    let configured = ConfiguredAdapters::new(
        &config,
        SourceMode::Collect,
        &CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
    )
    .unwrap();
    assert!(configured.contract.destination().starts_with("clickhouse:"));
    let policy = delivery_policy(configured.destination.as_ref());
    assert_eq!(policy.visibility_expected_ms, Some(0), "an insert is answered when its rows can be read");
    assert_ne!(configured.contract.schema_digest(), culprit_store_adx::catalog::SchemaCatalog::new().unwrap().digest());
    assert!(!config.state.exists());
    let path = root.path().join("collector.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
        .validate(&CollectorConfig::from_file(&path).unwrap())
        .unwrap();
    let TargetConfig::ClickHouse(culprit_store_clickhouse::write::WriteOptions { credential, .. }) = &mut config.target
    else {
        panic!("ClickHouse fixture")
    };
    *credential = "analytics".into();
    assert!(
        CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .validate(&config)
            .is_err(),
        "a token profile cannot silently become a password profile"
    );
}

#[test]
fn collector_runtime_credentials_and_synthesizer_are_set_once() {
    use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
    use culprit_native_collector::collector::synthesis::{Synthesis, SynthesisInput, Synthesizer};

    struct UnusedResolver;
    impl CredentialResolver for UnusedResolver {
        fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
            panic!("not invoked")
        }
        fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
            panic!("not invoked")
        }
        fn validate_password(&self, _: &str) -> Result<()> {
            panic!("not invoked")
        }
        fn password(&self, _: &str) -> Result<PasswordCredential> {
            panic!("not invoked")
        }
    }

    struct UnusedSynthesizer;
    impl Synthesizer for UnusedSynthesizer {
        fn analyzer(&self) -> culprit_model::ComponentVersion {
            culprit_model::ComponentVersion {
                component: "test-analyzer".into(),
                version: Some("1.0.0".into()),
                revision: None,
            }
        }
        fn rules_version(&self) -> &str {
            "test-rules-1"
        }
        fn synthesize(&self, _: &SynthesisInput) -> Result<Synthesis> {
            panic!("not invoked")
        }
    }

    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
    let second_creds = CollectorRuntime::new(roster.clone())
        .with_credentials(Arc::new(UnusedResolver))
        .unwrap()
        .with_credentials(Arc::new(UnusedResolver))
        .err()
        .expect("second with_credentials call must be refused");
    assert_eq!(second_creds.code, culprit_model::error::ErrorCode::InvalidInput);

    let second_synth = CollectorRuntime::new(roster)
        .with_synthesizer(Arc::new(UnusedSynthesizer))
        .unwrap()
        .with_synthesizer(Arc::new(UnusedSynthesizer))
        .err()
        .expect("second with_synthesizer call must be refused");
    assert_eq!(second_synth.code, culprit_model::error::ErrorCode::InvalidInput);
}

#[test]
fn offline_validation_accepts_readonly_workspace_without_writing_sidecars_or_state() {
    let root = tempfile::tempdir().unwrap();
    let cfg = config(root.path());
    let connections_toml = cfg.workspace.join("connections.toml");
    let raw_toml = std::fs::read(&connections_toml).unwrap();
    // Simulate a pure declarative container bind mount (/fixture/workspace/connections.toml only, no sidecars).
    for entry in std::fs::read_dir(&cfg.workspace).unwrap() {
        let path = entry.unwrap().path();
        if path != connections_toml {
            std::fs::remove_file(path).unwrap();
        }
    }
    std::fs::write(&connections_toml, raw_toml).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&connections_toml, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&cfg.workspace, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    let result = CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster())).validate(&cfg);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg.workspace, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&connections_toml, std::fs::Permissions::from_mode(0o600));
    }
    result.unwrap();
    let entries: Vec<_> =
        std::fs::read_dir(&cfg.workspace).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(entries, ["connections.toml"]);
    assert!(!cfg.state.exists());
}

mod file_feeds;
mod monitoring;
#[cfg(any(
    all(feature = "mssql", debug_assertions),
    feature = "postgres-native-tests",
    feature = "mysql-native-tests",
    feature = "yugabyte-native-tests"
))]
mod product_read;
mod profile_resolution;
#[cfg(all(feature = "mssql", debug_assertions))]
mod replica_switch;
mod startup;

#[tokio::test]
async fn normal_host_installs_pure_analysis_without_source_routes_or_credentials_and_retains_its_policy() {
    let directory = tempfile::tempdir().unwrap();
    let workspace_path = directory.path().join("no-workspace-files");
    let runtime = CollectorRuntime::empty(std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let workspace = runtime.host(&workspace_path);
    let automatic = configured(&runtime, &workspace).unwrap();
    let path = directory.path().join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    install(&mut outbox, &automatic, &CancellationToken::new()).await.unwrap();
    drop(outbox);
    let mut reopened = Outbox::open(crate::capture_fixture_roster(), &path).unwrap();
    reopened.recover().await.unwrap();
    install(&mut reopened, &automatic, &CancellationToken::new()).await.unwrap();
    let guard = culprit_model::limits::OperationGuard::new(ANALYSIS_BUDGET.timeout).unwrap();
    assert!(matches!(
        reopened.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap(),
        culprit_native_collector::collector::synthesis::SynthesisTurn::Idle
    ));
    assert!(!workspace_path.exists(), "pure installation must not discover credentials or saved source routes");
}

#[cfg(feature = "store-clickhouse")]
#[test]
fn deployment_assets_use_writer_layouts_without_credentials() {
    use culprit_model::StoreKind;
    use culprit_native_collector::collector_service::deployment_assets;

    let adx = StoreKind::parse("adx").unwrap();
    let clickhouse = StoreKind::parse("clickhouse").unwrap();
    let unsupported = StoreKind::parse("fixture").unwrap();
    assert!(deployment_assets(&adx, true).is_err());
    assert!(deployment_assets(&unsupported, false).is_err());
    let (result, script) = deployment_assets(&adx, false).unwrap();
    let expected = culprit_store_adx::WRITE.deployment().unwrap();
    assert_eq!(result, serde_json::to_value(&expected).unwrap());
    assert_eq!(script, expected.script());
    for (replicated, layout) in [
        (false, culprit_store_clickhouse::deployment::TableLayout::SingleNode),
        (true, culprit_store_clickhouse::deployment::TableLayout::Replicated),
    ] {
        let (result, script) = deployment_assets(&clickhouse, replicated).unwrap();
        let expected = culprit_store_clickhouse::WRITE.deployment(layout).unwrap();
        assert_eq!(result, serde_json::to_value(&expected).unwrap());
        assert_eq!(script, expected.script());
    }
}
