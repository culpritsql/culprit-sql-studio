//! Structural admission fixture only. Its synthetic cost artifact does not qualify any production recipe.
use super::{
    ActivityWait, CollectionDescription, DiagnosticActivityRow, DiagnosticEpisode, DiagnosticInvestigationIntent,
    ExportedRecord, FocusedRecipeKind, ReadWorkMetrics, RecipeAdmission, RecipeCostReceipt, RecipeCostScope,
    RecipeDescriptor, RecipeSelector, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord,
    observe_diagnostic_activity,
};
use crate::capture_fixtures::{activity::activity_evidence_cases, fixture};
use culprit_model::ComponentVersion;
use culprit_model::MeasurementScope;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::{CollectionBudget, DiagnosticEvidenceRef, ReadQueryMetrics, collector_fleet::ActivityPolicy};
pub mod compiler_admission;
pub mod memory;

pub mod shared;

#[derive(Clone)]
pub struct InvestigationFixture {
    pub intent: DiagnosticInvestigationIntent,
    pub episode: DiagnosticEpisode,
    pub recipe: RecipeDescriptor,
    pub source: CollectionDescription,
    pub record: ExportedRecord,
    pub baseline_source: CollectionDescription,
    pub baseline_record: ExportedRecord,
}

pub fn investigation_fixture() -> InvestigationFixture {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut baseline_source, mut records) = activity_evidence_cases().remove(0);
    let TelemetryRecord::Activity(mut observation) = records.remove(0) else { unreachable!() };
    observation.waiting_on_lock = None;
    observation.elapsed_ms = Some(culprit_model::Counter::new(1_000));
    observation.wait = Some(ActivityWait {
        class: None,
        native_type: Some("PAGELATCH_EX".into()),
        elapsed_ms: Some(culprit_model::Counter::new(1_000)),
        owners: vec![],
        resources: None,
        identified_resources: vec![ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7:1:4144"),
        }],
    });
    let SourceObservation::Activity { snapshot: frame, .. } = &mut baseline_source.observation else { unreachable!() };
    frame.native_rows = 1;
    frame.observations = 1;
    frame.coverage = StateSourceCoverage::collected(baseline_source.source.clone(), 1);
    let capture = fixture().0.capture;
    let baseline_record = ExportedRecord::new_in(
        &baseline_source,
        &capture,
        TelemetryRecord::from(observation.as_ref().clone()),
        roster.require(&baseline_source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(
        &baseline_source,
        &digest(b"investigation-fixture-native-baseline-manifest"),
        &baseline_record,
        0,
    )
    .unwrap();
    let rows = [DiagnosticActivityRow { reference: &reference, observation: &observation }];
    let update = observe_diagnostic_activity(
        &baseline_source,
        &reference.capture_ref(),
        &rows,
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    assert_eq!(update.checkpoint.episodes.len(), 1);
    let episode = update.checkpoint.episodes[0].clone();
    let focus = update.focuses[0].1.clone();
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        target: baseline_source.target.clone(),
        source: "fixture-native-cost".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("fixture-native-cost".into(), 1)],
        }),
    };
    let record = ExportedRecord::new_in(
        &source,
        &CaptureIdentity {
            observation_id: "fixture-cost-observation".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-cost-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        investigation_cost_record(&source),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let component = ComponentVersion::package("fixture-native-reader", "1.0.0", Some("fixture-native-reader-build"));
    let receipt = RecipeCostReceipt {
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
        )),
        recipe_id: "fixture.page-wait-focus".into(),
        recipe_version: 1,
        scope: RecipeCostScope::Activity(episode.scope.clone()),
        component: component.clone(),
        tested_budget: CollectionBudget {
            page_rows: 1,
            max_snapshot_rows: 1,
            max_queries: 3,
            statement_timeout_ms: 1_000,
            total_timeout_ms: 5_000,
            ..Default::default()
        },
        evidence: DiagnosticEvidenceRef::from_export(
            &source,
            &digest(b"investigation-fixture-native-cost-manifest"),
            &record,
            0,
        )
        .unwrap(),
        read_metrics: ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: Default::default(),
            templates: vec![ReadQueryMetrics {
                template_id: digest(b"investigation-fixture-native-query"),
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                completed_tasks: 2,
                failures: 0,
                timeouts: 0,
                cancellations: 0,
                unconfirmed_cancellations: 0,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(2),
                charged_value_bytes: culprit_model::Counter::new(4096),
                client_elapsed_ms: 1.25,
                slowest: None,
            }],
        },
    };
    let recipe = RecipeDescriptor {
        id: receipt.recipe_id.clone(),
        version: receipt.recipe_version,
        late_by_seconds: 0,
        purpose: RecipePurpose::Investigation,
        selector: RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::PageWait,
        )),
        subjects: vec![RecipeSubject::Database],
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Measured(Box::new(receipt)),
        keeps_seconds: None,
        uses: None,
    };
    let intent =
        DiagnosticInvestigationIntent::new(&episode, &recipe, focus, &component, &CollectionBudget::default()).unwrap();
    InvestigationFixture { intent, episode, recipe, source, record, baseline_source, baseline_record }
}

/// The gauge, counter set and observation all refer to the same measured resource.
pub(crate) fn investigation_cost_record(source: &CollectionDescription) -> TelemetryRecord {
    let scope = match &source.target {
        culprit_protocol::CollectionTarget::Database(_) => MeasurementScope::Database,
        culprit_protocol::CollectionTarget::Shared(_) => MeasurementScope::Server,
        culprit_protocol::CollectionTarget::ConfiguredConnection(_) => panic!("a cost gauge requires a resource"),
    };
    let cost = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new("owned-native-observer"),
        scope,
        counters: vec![NativeCounterSample::gauge(
            "logical_reads",
            12,
            CounterUnit::Count,
            scope,
            "native-observer",
            "logical_reads",
        )],
        properties: Default::default(),
    };
    TelemetryRecord::Operational(culprit_core::Observation::from_counters(source.source.clone(), cost).unwrap())
}
