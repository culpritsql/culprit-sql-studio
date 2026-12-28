//! Synthetic native identities, admission points and structural receipts. No fixture qualifies production work.
use super::{
    CollectionDescription, DiagnosticActivityRow, DiagnosticInvestigationIntent, ExportedRecord, FocusedRecipeKind,
    InvestigationFixture, MeasurementScope, RecipeAdmission, RecipeSelector, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, memory::request_memory_investigation_fixture,
    observe_diagnostic_activity,
};
use crate::capture_fixtures::mssql_test_ext::MssqlDiagnosticSignal;
use crate::capture_fixtures::mssql_test_ext::{ActivityCompilationAdmissionFocusResult, CompilerWaiterObservation};
use culprit_core::telemetry::EngineSignal;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::{CollectionRequest, DiagnosticFocusPlan, DiagnosticSignal};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    time::SourceContinuity,
};
use culprit_mssql::request_work::compiler::focus::CompilerEvidence;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::{CollectionBudget, DiagnosticEvidenceRef, collector_fleet::ActivityPolicy};

pub fn compiler_admission_investigation_fixture() -> InvestigationFixture {
    let roster = culprit_portable_roster::builtin_roster();
    let mut fixture = request_memory_investigation_fixture();
    let TelemetryRecord::Activity(mut original) = fixture.baseline_record.record.clone() else {
        panic!("activity fixture")
    };
    let wait = original.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::CompilationAdmission);
    wait.native_type = Some("RESOURCE_SEMAPHORE_QUERY_COMPILE".into());
    fixture.baseline_record = ExportedRecord::new_in(
        &fixture.baseline_source,
        &fixture.baseline_record.capture,
        TelemetryRecord::Activity(original),
        roster.require(&fixture.baseline_source.target.engine()).unwrap(),
    )
    .unwrap();
    let reference = DiagnosticEvidenceRef::from_export(
        &fixture.baseline_source,
        &digest(b"synthetic-original-compiler-manifest"),
        &fixture.baseline_record,
        0,
    )
    .unwrap();
    let TelemetryRecord::Activity(original) = &fixture.baseline_record.record else { panic!("activity fixture") };
    let observed = observe_diagnostic_activity(
        &fixture.baseline_source,
        &reference.capture_ref(),
        &[DiagnosticActivityRow { reference: &reference, observation: original }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    fixture.episode = observed
        .checkpoint
        .episodes
        .into_iter()
        .find(|episode| {
            matches!(
                episode.signal,
                DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }))
            )
        })
        .unwrap();
    let DiagnosticFocusPlan::Ready(focus) =
        fixture.episode.plan_focus(&fixture.baseline_source, original, &reference).unwrap()
    else {
        panic!("compiler question")
    };
    fixture.recipe.id = "fixture.compiler-admission-focus".into();
    fixture.recipe.selector = RecipeSelector::Focused(FocusedRecipeKind::Mssql(
        culprit_mssql_portable::capture::MssqlFocusedRecipeKind::CompilationAdmission,
    ));
    let RecipeAdmission::Measured(receipt) = &mut fixture.recipe.admission else { panic!("synthetic approval") };
    receipt.recipe_id = fixture.recipe.id.clone();
    receipt.selector = fixture.recipe.selector.clone();
    receipt.scope = fixture.episode.scope.clone().into();
    receipt.tested_budget.max_snapshot_rows = 64;
    receipt.tested_budget.page_rows = 64;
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

pub fn compiler_admission_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let fixture = compiler_admission_investigation_fixture();
    let focus = fixture.intent.focus.activity_participant().unwrap();
    let at = "2020-01-01T12:00:01Z";
    let waiter = CompilerWaiterObservation { observed_at: at.into(), request: focus.original.clone() };
    let mut records = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
        waiter.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::CompilerWaiter(Box::new(waiter)),
        )),
    ))];
    for (pool, gate, active, waiting, threshold) in
        [("2", "Big Gateway", 1, 3, "-1"), ("3", "Small Gateway", 2, 0, "9007199254740993")]
    {
        let object = "sys.dm_exec_query_optimizer_memory_gateways";
        let identity = NativeIdentity::new(gate).qualified("native_object", object).qualified("resource_pool_id", pool);
        let mut counters = [
            ("maximum-compilers", "max_count", 4),
            ("active-compilers", "active_count", active),
            ("waiting-compilers", "waiter_count", waiting),
        ]
        .into_iter()
        .map(|(key, name, value)| {
            NativeCounterSample::gauge(key, value, CounterUnit::Count, MeasurementScope::Server, object, name)
        })
        .collect::<Vec<_>>();
        if threshold != "-1" {
            counters.push(NativeCounterSample::gauge(
                "admission-threshold-bytes",
                threshold.parse().unwrap(),
                CounterUnit::Bytes,
                MeasurementScope::Server,
                object,
                "threshold",
            ));
        }
        let native = NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity,
            scope: MeasurementScope::Server,
            counters,
            properties: [
                ("threshold".into(), threshold.into()),
                ("threshold_factor".into(), "8".into()),
                ("is_active".into(), if threshold == "-1" { "0" } else { "1" }.into()),
            ]
            .into(),
        };
        let row = culprit_core::Observation::from_counters(
            culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
            native,
        )
        .unwrap();
        assert!(row.compiler_gateway_facts().is_ok());
        records.push(TelemetryRecord::Operational(row));
    }
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                observed_from: at.into(),
                observed_until: at.into(),
                records: records.len() as u32,
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.into(),
                    records.len() as u32,
                )],
            },
            crate::capture_fixtures::MssqlFact::FocusedCompilationAdmissionScope {
                result: Box::new(ActivityCompilationAdmissionFocusResult {
                    focus: focus.clone(),
                    observed_from: at.into(),
                    observed_until: at.into(),
                    source: FocusSourceState::Matched,
                    membership: CompilationAdmissionMembership::Observed,
                    gateways: records.len() as u32 - 1,
                    waiters: None,
                }),
            },
        ),
    };
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: fixture.intent.subject(),
                selection: fixture.intent.selection().unwrap(),
                budget: fixture.intent.qualification.budget().clone()
            })
            .is_ok()
    );
    (source, records)
}
