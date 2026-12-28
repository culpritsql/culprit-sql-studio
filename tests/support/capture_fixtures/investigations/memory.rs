//! Synthetic native points and structural receipts test transport; no fixture grants production work authority.
use super::{
    CollectionDescription, DiagnosticActivityRow, DiagnosticInvestigationIntent, ExportedRecord, FocusedRecipeKind,
    InvestigationFixture, RecipeAdmission, RecipeSelector, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, investigation_fixture, observe_diagnostic_activity,
};
use crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticSignal;
use crate::capture_fixtures::mssql_test_ext::{ActivityRequestMemoryFocusResult, ExecutionGrantObservation};
use crate::capture_fixtures::observations::request_memory_evidence;
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::{CollectionRequest, DiagnosticFocusPlan, DiagnosticSignal};
use culprit_model::Counter;
use culprit_model::NativeActivityIdentity;
use culprit_model::plan::ActivityClient;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::SourceContinuity,
};
use culprit_mssql::request_work::memory::{ExecutionGrantState, MAX_REQUEST_MEMORY_OBSERVATIONS};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};
use culprit_protocol::{ActivityBlockingStatus, ActivityWaitClass};
use culprit_protocol::{CollectionBudget, DiagnosticEvidenceRef, SourcePartition, collector_fleet::ActivityPolicy};

pub fn request_memory_investigation_fixture() -> InvestigationFixture {
    request_memory_investigation_fixture_with_peers(0)
}

pub fn request_memory_investigation_fixture_with_peers(peers: usize) -> InvestigationFixture {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(peers < MAX_REQUEST_MEMORY_OBSERVATIONS);
    let mut fixture = investigation_fixture();
    let (native, _) =
        request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, true);
    fixture.baseline_source.partition = native.partition;
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = &mut fixture.baseline_source.partition else {
        unreachable!()
    };
    member.native.id = "private-memory-native-member".into();
    member.namespace.id = "private-memory-native-namespace".into();
    *epoch = Some("private-memory-native-epoch".into());
    let epoch = fixture.baseline_source.partition.native_epoch().unwrap().to_owned();
    fixture.baseline_source.source = "private-original-memory-native-source".into();
    let SourceObservation::Activity { snapshot: frame, .. } = &mut fixture.baseline_source.observation else {
        unreachable!()
    };
    frame.epoch = Some(epoch);
    frame.database_writable = Some(true);
    frame.coverage.source = fixture.baseline_source.source.clone();
    let TelemetryRecord::Activity(mut original) = fixture.baseline_record.record.clone() else { unreachable!() };
    original.blocking_status = ActivityBlockingStatus::Unknown;
    original.elapsed_ms = Some(Counter::new(1));
    original.statement = DefinitionPayload::sql_with_grammar(
        "SELECT private_memory_original_column FROM dbo.private_memory_original_table WHERE id=9264",
        roster.require(&fixture.baseline_source.target.engine()).unwrap().grammar(),
    );
    original.client = Some(ActivityClient {
        application: Some("private-memory-client-application".into()),
        user: Some("private-memory-login".into()),
        host: Some("private-memory-host".into()),
    });
    let wait = original.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::ExecutionGrant);
    wait.native_type = Some("RESOURCE_SEMAPHORE".into());
    wait.identified_resources.clear();
    wait.owners.clear();
    fixture.baseline_record = ExportedRecord::new_in(
        &fixture.baseline_source,
        &fixture.baseline_record.capture,
        TelemetryRecord::Activity(original),
        roster.require(&fixture.baseline_source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(
        &fixture.baseline_source,
        &digest(b"request-memory-original-native-manifest"),
        &fixture.baseline_record,
        0,
    )
    .unwrap();
    let TelemetryRecord::Activity(original) = &fixture.baseline_record.record else { unreachable!() };
    let update = observe_diagnostic_activity(
        &fixture.baseline_source,
        &reference.capture_ref(),
        &[DiagnosticActivityRow { reference: &reference, observation: original }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    fixture.episode = update
        .checkpoint
        .episodes
        .iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }))
            )
        })
        .unwrap()
        .clone();
    let DiagnosticFocusPlan::Ready(focus) =
        fixture.episode.plan_focus(&fixture.baseline_source, original, &reference).unwrap()
    else {
        unreachable!()
    };
    fixture.recipe.id = "fixture.request-memory-focus".into();
    fixture.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::RequestMemory,
    ));
    let RecipeAdmission::Measured(receipt) = &mut fixture.recipe.admission else { unreachable!() };
    receipt.recipe_id = fixture.recipe.id.clone();
    receipt.selector = fixture.recipe.selector.clone();
    receipt.scope = fixture.episode.scope.clone().into();
    receipt.tested_budget.max_snapshot_rows = (peers + 1).try_into().unwrap();
    receipt.tested_budget.page_rows = receipt.tested_budget.max_snapshot_rows.min(64);
    let component = receipt.component.clone();
    fixture.intent = DiagnosticInvestigationIntent::new(
        &fixture.episode,
        &fixture.recipe,
        *focus,
        &component,
        &CollectionBudget::default(),
    )
    .unwrap();
    fixture
}

pub fn focused_request_memory_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    focused_request_memory_evidence_with_peers(0)
}

/// One original waiter and a bounded observed resource subset. The synthetic approval has no production authority.
pub fn focused_request_memory_evidence_with_peers(peers: usize) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let fixture = request_memory_investigation_fixture_with_peers(peers);
    let focus = fixture.intent.focus.activity_participant().unwrap();
    let (_, mut rows) =
        request_memory_evidence(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, true);
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
    )) = &mut row.body
    else {
        unreachable!()
    };
    let at = "2020-01-01T12:00:01Z".to_owned();
    grant.identity = NativeIdentity::new("fixture-request-memory-grant")
        .qualified("request-generation", &focus.original.key.request.as_ref().unwrap().generation);
    grant.observed_at = at.clone();
    grant.state = ExecutionGrantState::Waiting;
    grant.granted_without_offset = None;
    grant.granted_kibibytes = None;
    grant.wait_ms = Some(Counter::new(40_000));
    grant.native_null_columns.retain(|column| column != "wait_time_ms");
    grant.native_null_columns.extend(["grant_time".into(), "granted_memory_kb".into()]);
    grant.request = Some(focus.original.clone());
    grant.statement_relationship = GrantStatementRelationship::ObservedCurrentStatement;
    if peers > 0 {
        grant.resource = Some(NativeIdentity::new("2").qualified("resource_semaphore_id", "0"));
        grant.native_properties.insert("pool_id".into(), "2".into());
        grant.native_null_columns.retain(|column| column != "pool_id");
    }
    row.key = grant.key().unwrap();
    let mut source = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: grant.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: crate::capture_fixtures::focused_request_memory(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                observed_from: at.clone(),
                observed_until: at.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(grant.source.clone(), 1, true)],
            },
            Box::new(ActivityRequestMemoryFocusResult {
                focus: focus.clone(),
                observed_from: at.clone(),
                observed_until: at,
                source: FocusSourceState::Matched,
                membership: RequestMemoryMembership::Observed,
                subject: Some(grant.identity.clone()),
                resource: grant.resource.clone(),
                peers: 0,
                others: None,
            }),
        ),
    };
    for index in 0..peers {
        rows.push(peer(&rows[0], index));
    }
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::FocusedRequestMemoryScope {
                result,
            })),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    snapshot.records = rows.len().try_into().unwrap();
    snapshot.sources[0].records = snapshot.records;
    result.peers = snapshot.records - 1;
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: fixture.intent.subject(),
                selection: fixture.intent.selection().unwrap(),
                budget: fixture.intent.qualification.budget().clone()
            })
            .is_ok()
    );
    (source, rows)
}

fn grant_observation(row: &TelemetryRecord) -> &ExecutionGrantObservation {
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
            )),
        ..
    }) = row
    else {
        unreachable!()
    };
    grant
}

fn peer(original: &TelemetryRecord, index: usize) -> TelemetryRecord {
    let mut grant = grant_observation(original).clone();
    let identity = format!("{}:0", 1000 + index);
    grant.identity = NativeIdentity::new(identity).qualified("request-generation", format!("peer-request-{index}"));
    grant.state = ExecutionGrantState::Granted;
    grant.granted_without_offset = Some("2020-01-01T11:59:59.003".into());
    grant.granted_kibibytes = Some(Counter::new(64));
    grant.requested_kibibytes = Some(Counter::new(64));
    grant.required_kibibytes = Some(Counter::new(64));
    grant.wait_ms = None;
    grant.native_null_columns.retain(|name| !matches!(name.as_str(), "grant_time" | "granted_memory_kb"));
    if !grant.native_null_columns.iter().any(|name| name == "wait_time_ms") {
        grant.native_null_columns.push("wait_time_ms".into());
    }
    let request = grant.request.as_mut().unwrap();
    request.key.session = NativeActivityIdentity {
        id: (1000 + index).to_string(),
        generation: format!("2020-01-01T07:{:02}:{:02}.1533333", 1 + (index / 60) % 59, index % 60),
    };
    request.key.request = Some(NativeActivityIdentity { id: "0".into(), generation: format!("peer-request-{index}") });
    request.statement_identity = Some(NativeIdentity::new(format!("peer-statement-{index}")));
    request.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    request.state = "running".into();
    request.wait = None;
    grant.statement_relationship = GrantStatementRelationship::Unresolved;
    assert!(grant.is_valid());
    TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        grant.source.clone(),
        grant.key().unwrap(),
        culprit_core::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::ExecutionGrant(Box::new(grant))),
    ))
}
