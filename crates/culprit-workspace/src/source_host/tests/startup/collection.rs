//! Exercise the service boundary through the public runtime, including the final release of both writers.

use super::*;
use culprit_auth::{
    BearerTokenProvider, CredentialResolver, DatabaseCredential, DatabaseTokenProvider, DatabaseTokenRequest,
    PasswordCredential,
};
use culprit_native_collector::collector::{
    analytical::test_support::{QualificationFixture, QualificationFixtureCase},
    fleet::FleetJournal,
};
use culprit_portable_roster::engine_ids;
use std::sync::OnceLock;

/// Only the local activity fixture may resolve a database credential. The warehouse
/// cannot contact a remote endpoint even if delivery races the last collection event.
#[derive(Clone, Default)]
pub(super) struct LocalProfiles {
    database_reads: Arc<AtomicUsize>,
    warehouse_answers_after: Duration,
}

impl LocalProfiles {
    pub(super) fn slow_warehouse(answers_after: Duration) -> Self {
        Self { warehouse_answers_after: answers_after, ..Self::default() }
    }
}

impl CredentialResolver for LocalProfiles {
    fn database(&self, name: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        assert_eq!(name, "source");
        Ok(Arc::new(self.clone()))
    }
    fn bearer(&self, name: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        assert_eq!(name, "analytics");
        Ok(Arc::new(OfflineWarehouse(self.warehouse_answers_after)))
    }
    fn validate_password(&self, _: &str) -> Result<()> {
        panic!("no password profile")
    }
    fn password(&self, _: &str) -> Result<PasswordCredential> {
        panic!("no password acquisition")
    }
}

#[async_trait::async_trait]
impl DatabaseTokenProvider for LocalProfiles {
    fn auth_kind(&self) -> AuthKind {
        AuthKind::ENTRA
    }

    async fn database_token(&self, request: DatabaseTokenRequest<'_>) -> Result<DatabaseCredential> {
        assert_eq!(request.host, "never-contact.invalid");
        self.database_reads.fetch_add(1, Ordering::SeqCst);
        Ok(DatabaseCredential { token: "synthetic-test-credential".into(), username: None })
    }
}

struct OfflineWarehouse(Duration);

#[async_trait::async_trait]
impl BearerTokenProvider for OfflineWarehouse {
    async fn bearer_token(&self, _: &str) -> Result<culprit_model::Secret> {
        tokio::time::sleep(self.0).await;
        Err(DeliveryProblem::Transport.error())
    }
}

#[derive(Default)]
struct SingleCapture {
    enrollment: OnceLock<MonitoringEnrollmentSummary>,
    event: OnceLock<FleetCollectionEvent>,
}

impl ServiceReporter for SingleCapture {
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        assert!(self.enrollment.set(summary.clone()).is_ok());
        Ok(())
    }

    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        assert!(self.enrollment.get().is_some(), "enrollment must precede the first source event");
        assert!(self.event.set(event.clone()).is_ok(), "work limit exceeded");
        Ok(())
    }

    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        panic!("no existing source debt")
    }

    fn delivery(&self, _: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        if let Err(error) = result {
            assert_eq!(error.detail, DeliveryProblem::Transport.error().detail);
        }
        Ok(())
    }
}

pub(super) struct ActivityService {
    pub(super) fixture: QualificationFixture,
    credentials: Arc<LocalProfiles>,
    reporter: SingleCapture,
}

impl ActivityService {
    pub(super) fn new() -> Self {
        Self {
            fixture: QualificationFixture::baseline_activity(QualificationFixtureCase::Approve),
            credentials: Arc::new(LocalProfiles::default()),
            reporter: SingleCapture::default(),
        }
    }

    pub(super) fn serve(&self, runtime: CollectorRuntime) -> CollectorRuntime {
        let registration = super::super::monitoring::activity_registration(&self.fixture);
        let runtime = runtime.with_provider(engine_ids::MSSQL, registration).unwrap();
        runtime.with_credentials(self.credentials.clone()).unwrap()
    }

    pub(super) fn opens(&self) -> usize {
        self.fixture.opens()
    }

    pub(super) async fn run_once(&self, runtime: CollectorRuntime, config: &CollectorConfig) -> Result<FleetSummary> {
        runtime.run(config, SourceMode::Collect, &CancellationToken::new(), Some(1), &self.reporter).await
    }
}

#[tokio::test]
async fn bounded_service_reports_an_empty_enrollment_without_requesting_a_credential_or_opening_the_fleet() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    config.inventory.targets[0].schedules.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: CollectionBudget::default() };
    let (runtime, _) = provision(&config).await;
    let service = ActivityService::new();

    let error = service.run_once(service.serve(runtime), &config).await.unwrap_err();
    assert_eq!(error.detail, CollectionStop::SourceNotReady.error().detail);
    let summary = service.reporter.enrollment.get().unwrap();
    assert!(summary.automatic.is_empty());
    assert_eq!(summary.gaps.len(), 1);
    assert_eq!(summary.gaps[0].reason, culprit_protocol::MonitoringGapReason::AdmissionUnsupported);
    assert!(service.reporter.event.get().is_none());
    assert_eq!(service.credentials.database_reads.load(Ordering::SeqCst), 0);
    assert_eq!(service.fixture.opens(), 0);
    assert!(!config.state.join("fleet").exists());
}

#[tokio::test]
async fn bounded_service_collects_once_and_releases_the_assignment_and_durable_capture_for_replay() {
    let root = tempfile::tempdir().unwrap();
    let mut config = external_config(root.path());
    config.health_listen.set_port(0);
    let (runtime, local) = provision(&config).await;
    let service = ActivityService::new();
    let summary = service.run_once(service.serve(runtime), &config).await.unwrap();

    assert_eq!((summary.attempts, summary.complete, summary.incomplete), (1, 1, 0));
    assert_eq!(service.reporter.enrollment.get().unwrap().explicit_schedules, 1);
    assert_eq!(service.credentials.database_reads.load(Ordering::SeqCst), 1);
    assert_eq!(service.fixture.opens(), 1);
    assert_eq!(service.fixture.finishes(), 1);
    assert!(service.fixture.closed());
    let event = service.reporter.event.get().unwrap();
    assert_eq!(event.connection, "fixture");
    assert_eq!(event.schedule, "activity");
    let capture = event.capture.as_ref().unwrap();

    let _journal = FleetJournal::open(&config.state.join("fleet"), &config.inventory, &config.shard).await.unwrap();
    let mut outbox = Outbox::open(local.host.capture_admission(), &config.state.join("outbox")).unwrap();
    assert_eq!(outbox.recover().await.unwrap().source_debts, 0);
    let attempt = outbox.attempt_receipt(capture, None).await.unwrap();
    let original = outbox
        .delivery()
        .completed_qualification_for_connection(
            &event.connection,
            &attempt,
            TelemetryCollection::Activity,
            Default::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(original.source(), &service.fixture.source);
    assert_eq!(original.records().len(), service.fixture.source.observation.activity().unwrap().observations as usize);
}
