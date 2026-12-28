use super::*;
use crate::capture_fixtures::activity::activity_evidence_cases;
use crate::capture_fixtures::activity::activity_observation;
use culprit_admission::SourceGate;
use culprit_core::read_adapter::FrozenObservation;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    error::Result,
    error_detail::{CollectionStop, OutboxProblem},
    identity::{NativeIdentity, SharedResourceIdentity},
    plan::{DefinitionPayload, digest},
};
use culprit_model::{
    error::ErrorDetail,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, OutboxLimits, SourcePartition, SourceShutdown,
};
use culprit_read::{FrozenSource, ObservationReader};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
mod admission;
mod fleet_diagnostic;
mod shared;
mod unsettled_fleet;

#[derive(Clone)]
struct Baseline {
    source: CollectionDescription,
    observation: ActivityObservation,
    native_calls: Arc<AtomicU32>,
}
struct Reader {
    baseline: Baseline,
    queries: u32,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Baseline {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        crate::capture_fixture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(FrozenSource::new(Reader { baseline: self.clone(), queries: 0 }, request)?))
    }
}
#[async_trait::async_trait]
impl ObservationReader<BuiltinCaptureFiles> for Reader {
    async fn observe(&mut self, _: &CollectionRequest) -> Result<FrozenObservation> {
        self.queries += 1;
        self.baseline.native_calls.fetch_add(1, Ordering::SeqCst);
        Ok(FrozenObservation {
            description: self.baseline.source.clone(),
            records: vec![TelemetryRecord::from(self.baseline.observation.clone())],
        })
    }
    async fn verify(&mut self, source: &CollectionDescription) -> Result<bool> {
        self.queries += 1;
        self.baseline.native_calls.fetch_add(1, Ordering::SeqCst);
        Ok(*source == self.baseline.source)
    }
    fn query_count(&self) -> u32 {
        self.queries
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

async fn retained_parent(path: &Path) -> (Outbox, ActivityWaitFocus, Arc<AtomicU32>) {
    retained_parent_for_route(path, None, None).await
}

async fn retained_parent_for_route(
    path: &Path,
    member: Option<SharedResourceIdentity>,
    binding: Option<culprit_native_collector::collector::outbox::CaptureRoute<'_>>,
) -> (Outbox, ActivityWaitFocus, Arc<AtomicU32>) {
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), path, OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let (mut source, _) = activity_evidence_cases().remove(0);
    let SourceObservation::Activity { snapshot, header: None, scope: None } = &mut source.observation else { panic!() };
    snapshot.native_rows = 1;
    snapshot.observations = 1;
    snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), 1);
    if let Some(member) = member {
        source.partition = SourcePartition::InstanceLocal { member: Some(member), epoch: snapshot.epoch.clone() };
    }
    let mut observation = activity_observation(DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM dbo.orders WHERE tenant_id=9264",
        crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::MSSQL).grammar(),
    ));
    let resource = ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("7:1:4144") };
    observation.wait = Some(ActivityWait {
        class: None,
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1_000)),
        identified_resources: vec![resource.clone()],
        owners: vec![],
        resources: None,
    });
    let native_calls = Arc::new(AtomicU32::new(0));
    let factory = Baseline { source, observation, native_calls: native_calls.clone() };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget {
            max_queries: 2,
            max_pages: 1,
            max_snapshot_rows: 1,
            page_rows: 1,
            ..Default::default()
        },
    };
    let mut lease = if let Some(binding) = binding {
        outbox.reserve_saved("retained-baseline", &request, binding).await.unwrap()
    } else {
        outbox.reserve("retained-baseline", &request).await.unwrap()
    };
    let identity = lease.identity().clone();
    let directory = lease.directory().to_owned();
    let manifest = capture::collect(
        &SourceGate::default(),
        &factory,
        request,
        &directory,
        identity.clone(),
        &CancellationToken::new(),
        Some(&mut lease),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    lease.finish().await.unwrap();
    let input = outbox.diagnostic_input(&identity.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    let row = &input.rows[0];
    let TelemetryRecord::Activity(original) = &row.row.record else { panic!() };
    let snapshot = input.source.observation.activity().unwrap();
    let focus = ActivityWaitFocus {
        participant: ActivityRequestFocus {
            parent: row.reference.clone(),
            target: input.source.target.clone(),
            partition: input.source.partition.clone(),
            database_writable: snapshot.database_writable,
            source: input.source.source.clone(),
            epoch: snapshot.epoch.clone().unwrap(),
            original_observed_at: snapshot.at.clone(),
            original: original.as_ref().clone(),
            statement_identity: original.statement_identity.clone(),
        },
        resource,
    };
    assert!(focus.matches_parent(&input.source, original, &row.reference));
    assert_eq!(native_calls.load(Ordering::SeqCst), 2);
    (outbox, focus, native_calls)
}
fn request(focus: ActivityWaitFocus) -> CollectionRequest {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_wait_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            Box::new(focus),
        ),
        budget: CollectionBudget::default(),
    };
    request.validate().unwrap();
    request
}
fn fixture_collection_route(workspace: &Workspace) -> crate::connection::SavedRoute {
    let name = "fixture";
    workspace
        .connections()
        .add(crate::NewConnection {
            name: name.into(),
            input: "mssql://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    workspace.connections().saved_route(name).unwrap()
}

fn assert_no_workspace_work(workspace: &Workspace, directory: &Path) {
    assert!(!workspace.collection_admission_path().exists(), "native admission must not begin");
    assert!(!directory.exists(), "route and trust validation must not create output artifacts");
}

#[tokio::test]
async fn forged_original_clock_or_receipt_fails_after_owner_admission_and_before_native_work() {
    let root = tempfile::tempdir().unwrap();
    let workspace_path = root.path().join("workspace");
    let workspace = Workspace::open_in(&workspace_path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let route = fixture_collection_route(&workspace);
    let binding = culprit_native_collector::collector::outbox::CaptureRoute {
        id: &route.stored.id,
        generation: &route.stored.generation,
    };
    let (mut outbox, focus, native_calls) =
        retained_parent_for_route(&root.path().join("outbox"), None, Some(binding)).await;
    for changed in ["original", "native-clock", "receipt"] {
        let mut forged = focus.clone();
        match changed {
            "original" => forged.participant_mut().original.elapsed_ms = Some(culprit_model::Counter::new(123)),
            "native-clock" => forged.participant_mut().original_observed_at = "2020-01-01T12:00:00.000100001Z".into(),
            "receipt" => forged.participant_mut().parent.payload_sha256 = digest(b"a different native payload").into(),
            _ => unreachable!(),
        }
        assert!(forged.is_valid(), "{changed} is structurally valid but not the retained original");
        let error = workspace
            .collect_into_outbox(
                &workspace.connections().select(route.name.as_str()).unwrap(),
                request(forged),
                &mut outbox,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.detail,
                Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
                    | Some(ErrorDetail::Outbox(OutboxProblem::Integrity))
            ),
            "{changed}: {error:?}"
        );
        assert!(!workspace.collection_admission_path().exists());
        assert_eq!(outbox.status(10, None).await.unwrap().captures, 1, "{changed} must not reserve a capture");
        assert_eq!(native_calls.load(Ordering::SeqCst), 2);
    }
    let (source, original) = outbox.diagnostic_evidence(&focus.participant().parent).await.unwrap();
    assert!(focus.matches_parent(
        &source,
        match &original.record {
            TelemetryRecord::Activity(row) => row,
            _ => panic!(),
        },
        &focus.participant().parent
    ));
}

#[tokio::test]
async fn an_authenticated_focus_reaches_route_validation_before_admission_or_reservation() {
    let root = tempfile::tempdir().unwrap();
    let workspace_path = root.path().join("workspace");
    let workspace = Workspace::open_in(&workspace_path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let route = fixture_collection_route(&workspace);
    let binding = culprit_native_collector::collector::outbox::CaptureRoute {
        id: &route.stored.id,
        generation: &route.stored.generation,
    };
    let (mut outbox, focus, native_calls) =
        retained_parent_for_route(&root.path().join("outbox"), None, Some(binding)).await;
    let connections = workspace.connections();
    let selected = connections.select(route.name.as_str()).unwrap();
    workspace.connections().remove(route.name.as_str()).unwrap().report_retirement.unwrap();
    let error = workspace
        .collect_into_outbox(&selected, request(focus), &mut outbox, &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        CollectionStop::from_error(&error),
        CollectionStop::SourceChanged,
        "a valid parent must reach normal route validation"
    );
    assert!(!workspace.collection_admission_path().exists());
    let status = outbox.status(10, None).await.unwrap();
    assert_eq!((status.captures, status.source_debts, status.unfinished), (1, 0, 0));
    assert_eq!(native_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn collect_once_refuses_focused_work_without_an_immutable_parent_resolver() {
    let root = tempfile::tempdir().unwrap();
    let (_, focus, native_calls) = retained_parent(&root.path().join("outbox")).await;
    let workspace_path = root.path().join("workspace");
    let workspace = Workspace::open_in(&workspace_path, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let route = fixture_collection_route(&workspace);
    let output = root.path().join("focused-output");
    let error = workspace
        .collect_once(
            &workspace.connections().select(route.name.as_str()).unwrap(),
            request(focus),
            &output,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    assert!(!workspace.collection_admission_path().exists());
    assert!(!output.exists());
    assert_eq!(native_calls.load(Ordering::SeqCst), 2);
}
