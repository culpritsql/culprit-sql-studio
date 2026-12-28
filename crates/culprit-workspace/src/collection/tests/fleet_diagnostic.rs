use crate::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, TelemetryProvider,
    TelemetryRequest, Workspace,
};
use async_trait::async_trait;
use culprit_core::{LiveState, telemetry::*};
use culprit_model::error_detail::CollectionStop;
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner},
    health::CollectorHealth,
    outbox::Outbox,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, OutboxCaptureState, OutboxLimits, SourceShutdown,
    TelemetryStream,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(super) struct CursorProvider;

#[async_trait::async_trait]
impl TelemetryProvider for CursorProvider {
    async fn check_lost_read(
        &self,
        _: &culprit_protocol::lost_read::RecordedSessions,
    ) -> culprit_protocol::lost_read::ReadCheck {
        culprit_protocol::lost_read::ReadCheck::unknown(culprit_protocol::lost_read::EndUnknown::Unsupported)
    }
    fn telemetry_source(&self, input: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        input.require_ordinary()?;
        let (description, records) = crate::capture_fixtures::statement_work::statement_work_evidence_cases().remove(0);
        Ok(Box::new(InvalidCursorSource { description, records }))
    }
}

#[async_trait]
impl crate::ScanSource for CursorProvider {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&(engine_ids::MYSQL)).unwrap()
    }
    fn source_shutdown(&self) -> culprit_protocol::SourceShutdown {
        culprit_protocol::SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!()
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!()
    }
}

impl ProviderReads for CursorProvider {}

#[async_trait]
impl crate::QuerySession for CursorProvider {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        unreachable!()
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!()
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!()
    }
}

#[async_trait]
impl Provider for CursorProvider {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
}

struct InvalidCursorSource {
    description: CollectionDescription,
    records: Vec<TelemetryRecord>,
}

#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for InvalidCursorSource {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        Ok(self.description.clone())
    }
    fn query_count(&self) -> u32 {
        1
    }
    async fn read_page(&mut self, stream: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        assert_eq!(stream, TelemetryStream::OperationalSamples);
        Ok(CollectionRead::Page { records: std::mem::take(&mut self.records), next_cursor: Some(String::new()) })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        unreachable!("a stream refusal cannot verify the final header")
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

#[tokio::test]
async fn workspace_fleet_reports_the_rule_from_an_incomplete_native_capture() {
    let root = tempfile::tempdir().unwrap();
    let provider = ProviderRegistration::new(
        engine_ids::MYSQL,
        Arc::new(|_, _| Ok(Box::new(CursorProvider))),
        ProviderConstructionPolicy::DeferredNativeWork,
        vec![],
    )
    .unwrap();
    let workspace = Workspace::open_in(
        root.path().join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .with_provider(engine_ids::MYSQL, provider)
    .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "fixture".into(),
            input: "mysql://reader@fixture.invalid:3306/db".into(),
            engine: Some(engine_ids::MYSQL),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();

    let inventory = FleetInventory {
        targets: vec![FleetTarget {
            id: "fixture".into(),
            subject: CollectionSubject::Database,
            connection: "fixture".into(),
            shard: "one".into(),
            admission_group: "pool".into(),
            schedules: vec![FleetSchedule {
                id: "test".into(),
                every_seconds: 60,
                jitter_seconds: 0,
                collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters },
                budget: CollectionBudget::default(),
            }],
        }],
    };
    let health = CollectorHealth::new(&inventory, "one").unwrap();
    let mut outbox =
        Outbox::create(crate::capture_fixture_roster(), &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let journal = FleetJournal::open(&root.path().join("fleet"), &inventory, "one").await.unwrap();
    let mut runner = FleetRunner::new(&workspace, &inventory, "one", &journal, &mut outbox).unwrap();
    let mut events = Vec::new();
    let summary = runner
        .run(&CancellationToken::new(), Some(1), |event| {
            health.collection(event)?;
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();

    assert_eq!(summary.incomplete, 1);
    let [event] = events.as_slice() else { panic!("expected exactly one capture event") };
    assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
    assert_eq!(event.diagnostic.as_ref().unwrap().locator_in_test(), Some("capture.stream.cursor_present"));
    assert!(outbox.status(100, None).await.unwrap().entries.iter().any(|entry| {
        Some(&entry.capture) == event.capture.as_ref() && entry.state == OutboxCaptureState::Incomplete
    }));
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    assert!(metrics.lines().any(|line| line ==
        r#"culprit_collector_failure_diagnostics_total{operation="collection",locator="capture.stream.cursor_present",class=""} 1"#));
}
