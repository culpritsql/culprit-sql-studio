//! Controlled Query Store originals exercise the real question/answer contracts, not native cost qualification.
#[cfg(test)]
use super::PagedSnapshotDescription;
#[cfg(test)]
use super::SourceCompletion;
use super::{
    CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticCaptureDescription,
    DiagnosticCheckpointPart, DiagnosticEpisode, DiagnosticInvestigationEvent, DiagnosticInvestigationIntent,
    DiagnosticInvestigationOutcome, DiagnosticOriginalRow, DiagnosticRevision, ExportedRecord, MssqlAnswer,
    RecipeAdmission, RecipeCostScope, SnapshotDataset, SourceObservation, SourceReadAnswer, SourceReadExecutionScope,
    SourceReadFocus, SourceReadQuestion, SourceReadStageState, StateSnapshotDescription, TelemetryRecord,
};
use crate::capture_fixtures::{
    diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence},
    diagnostics::assert_diagnostic_capture,
    failing_hours::failing_statement,
    investigations::investigation_fixture,
    query_compilation_evidence,
};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::StateSourceCoverage,
    identity::NativeQueryIdentity,
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::query_store::failure::from_runtime;
use culprit_mssql::source_read::query_compilation::{QueryCompilationGap, QueryCompilationSelection};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition, SourceWorkState,
    collector_fleet::DiagnosticAttemptReceipt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryCompilationFollowupCase {
    Exact,
    Partial,
    Changed,
    Missing,
    Unavailable,
    LargeUnrelated,
}
impl QueryCompilationFollowupCase {
    pub const ALL: &'static [Self] = &[Self::Exact, Self::Partial, Self::Changed, Self::Missing, Self::Unavailable];
}

pub fn query_compilation_followup_result(
    original_source: &CollectionDescription,
    original_records: &[TelemetryRecord],
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
    case: QueryCompilationFollowupCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let failed = |row: &TelemetryRecord| match row {
        TelemetryRecord::QueryRuntime(row) => {
            let failure = from_runtime(&original_source.target.engine(), &original_source.source, row);
            failure.map(|failure| failure.query.clone())
        }
        _ => None,
    };
    let query = original_records.iter().find_map(failed).expect("original failed native Query Store query");
    let (_, mut rows) = query_compilation_evidence();
    let TelemetryRecord::Operational(row) = &mut rows[0] else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlQueryCompilation(point),
    )) = &mut row.body
    else {
        unreachable!()
    };
    point.identity = NativeQueryIdentity { query_id: query.id, qualifiers: query.qualifiers };
    if case == QueryCompilationFollowupCase::Changed {
        let at = chrono::DateTime::parse_from_rfc3339(&point.identity.qualifiers["initial_compile_at"]).unwrap()
            + chrono::Duration::seconds(1);
        point.identity.qualifiers.insert("initial_compile_at".into(), at.to_rfc3339());
    }
    row.key = point.key().unwrap();
    if case == QueryCompilationFollowupCase::LargeUnrelated {
        // Valid, inert SQL definitions only. No statement is executed; this tests paid canonical-file work.
        let sql = format!(
            "SELECT {}",
            (0..1024).map(|column| format!("0 AS [column_{column}_{}]", "a".repeat(100))).collect::<Vec<_>>().join(",")
        );
        let selected = rows.pop().unwrap();
        let mut unrelated = Vec::new();
        for query in 10000..10040 {
            let mut record = selected.clone();
            let TelemetryRecord::Operational(native) = &mut record else { unreachable!() };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlQueryCompilation(point),
            )) = &mut native.body
            else {
                unreachable!()
            };
            point.identity.query_id = query.to_string();
            point.statement = DefinitionPayload::sql_with_grammar(
                &sql,
                roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
            );
            native.key = point.key().unwrap();
            unrelated.push(record);
        }
        unrelated.insert(20, selected);
        rows = unrelated;
    }

    if matches!(case, QueryCompilationFollowupCase::Missing | QueryCompilationFollowupCase::Unavailable) {
        rows.clear()
    }
    let source = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
    let coverage = if case == QueryCompilationFollowupCase::Unavailable {
        StateSourceCoverage::unavailable(source.into(), culprit_model::ErrorCode::PermissionDenied, None)
    } else {
        StateSourceCoverage::observed(source.into(), rows.len() as u32, case != QueryCompilationFollowupCase::Partial)
    };
    let context = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        database_writable: execution.database_writable(),
        observed_from: "2020-01-01T12:00:02.000000000Z".into(),
        observed_until: "2020-01-01T12:00:03.000000000Z".into(),
    };
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: SourcePartition::Target,
        source: "query-compilation-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
                records: rows.len() as u32,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                sources: vec![coverage],
            },
            focus.question,
            focus.key().unwrap(),
            Box::new(context),
        ),
    };
    (source, rows)
}

pub struct QueryCompilationOriginal {
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
    pub original: ExportedRecord,
    pub episode: DiagnosticEpisode,
    pub focus: SourceReadFocus,
    pub execution: SourceReadExecutionScope,
}

pub fn query_compilation_followup_original() -> QueryCompilationOriginal {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, records) = diagnostic_original_evidence(DiagnosticOriginalCase::HistoryException);
    let capture = CaptureIdentity {
        observation_id: "query-history-compilation-basis".into(),
        revision: Some(CaptureRevision {
            outbox_id: "query-history-compilation-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let engine = source.target.engine();
    let exports = records
        .iter()
        .map(|record| ExportedRecord::new_in(&source, &capture, record.clone(), roster.require(&engine).unwrap()))
        .collect::<culprit_model::Result<Vec<_>>>()
        .unwrap();
    let mut positions = std::collections::BTreeMap::new();
    let references = exports.iter().map(|row| {
        let position = positions.entry(row.batch_id.as_str()).or_insert(0);
        *position += 1;
        DiagnosticEvidenceRef::from_export(&source, &digest(b"original-query-history"), row, *position - 1).unwrap()
    });
    let references = references.collect::<Vec<_>>();
    let failed = |row: &&ExportedRecord| match &row.record {
        TelemetryRecord::QueryRuntime(row) => from_runtime(&engine, &source.source, row).is_some(),
        _ => false,
    };
    let original = exports.iter().find(failed).cloned().unwrap();
    let rows = exports
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record });
    let episode = failing_statement(&source, &rows.collect::<Vec<_>>());
    let focus =
        episode.source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &source.source_read_context().unwrap()).unwrap();

    QueryCompilationOriginal { source, records, original, episode, focus, execution }
}

pub fn query_compilation_followup_evidence(
    case: QueryCompilationFollowupCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let QueryCompilationOriginal { source, original, episode, focus, execution, .. } =
        query_compilation_followup_original();
    let capture = original.capture.clone();
    let enrolled = episode.enroll_source_read(focus.clone()).unwrap();
    let collecting = enrolled.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
    let fixture = investigation_fixture();
    let component = fixture.intent.qualification.component().clone();
    let mut recipe = fixture.recipe;
    recipe.id = "fixture.query-history-compilation-context".into();
    recipe.selector = focus.question.selector();
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { unreachable!() };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = recipe.selector.clone();
    receipt.scope = RecipeCostScope::NativeRead(execution.clone());
    let intent = DiagnosticInvestigationIntent::new_source_read(
        &collecting,
        &recipe,
        focus.clone(),
        execution.clone(),
        &component,
        &recipe.budget,
    )
    .unwrap();
    let (result_source, result_rows) =
        query_compilation_followup_result(&source, std::slice::from_ref(&original.record), &focus, &execution, case);
    let result_capture =
        CaptureIdentity { observation_id: "query-history-compilation-result".into(), revision: capture.revision };
    let parent = DiagnosticCaptureRef {
        capture: result_capture.clone(),
        manifest_sha256: digest(b"original-compilation-result").into(),
        source_scope_id: result_source.captured_range().unwrap().scope_id,
    };
    let exports = result_rows
        .into_iter()
        .map(|row| {
            ExportedRecord::new_in(
                &result_source,
                &result_capture,
                row,
                roster.require(&result_source.target.engine()).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let refs = exports
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            DiagnosticEvidenceRef::from_export(&result_source, &parent.manifest_sha256, row, ordinal as u32).unwrap()
        })
        .collect::<Vec<_>>();
    let rows =
        refs.iter().zip(&exports).filter(|(_, row)| focus.retains_result_record(&row.record)).collect::<Vec<_>>();
    let answered = collecting
        .complete_source_read_from_originals(&intent, &source, &original, &result_source, &parent, &rows)
        .unwrap();
    let at = "2020-01-01T12:00:04.000000000Z";
    let revision = DiagnosticRevision::with_investigation(
        &collecting,
        answered,
        DiagnosticInvestigationEvent {
            intent: Box::new(intent),
            attempt: Some(DiagnosticAttemptReceipt {
                capture: result_capture,
                manifest_sha256: Some(parent.manifest_sha256.clone()),
            }),
            source_work: SourceWorkState::Quiescent,
            outcome: DiagnosticInvestigationOutcome::Captured { capture: parent.clone(), found: None },
        },
        at,
    )
    .unwrap()
    .unwrap();
    let mut checkpoint = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: source.target.clone(),
        input: parent.clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: if revision.episode.retained_in_checkpoint() { vec![revision.episode.clone()] } else { vec![] },
    };
    checkpoint.id = checkpoint.expected_id().unwrap();
    assert!(checkpoint.is_valid());
    let diagnostic_source = CollectionDescription {
        target: source.target,
        partition: SourcePartition::Target,
        source: DIAGNOSTICS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            parent,
            step_id: digest(b"query-history-compilation-answer"),
            analyzed_at: culprit_model::UtcInstant::parse(at).unwrap(),
            records: 1,
            checkpoint_records: 1,
            scope_bindings: [(revision.episode.scope.binding_key().unwrap(), revision.episode.scope.clone())].into(),
            refusals: Default::default(),
        }),
    };
    let records = vec![
        TelemetryRecord::Operational(culprit_core::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
        )),
        TelemetryRecord::DiagnosticCheckpoint(checkpoint),
    ];
    assert!(records.iter().all(TelemetryRecord::is_valid));
    (diagnostic_source, records)
}

/// This inspects the retained answer only; referenced execution/plan bodies are not silently reopened.
pub fn assert_query_compilation_followup_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
    case: QueryCompilationFollowupCase,
) {
    assert_diagnostic_capture(capture, source, records);
    let TelemetryRecord::Operational(native) = &capture.records()[0].row().record else { unreachable!() };
    let culprit_core::ObservationBody::DiagnosticRevision(revision) = &native.body else { unreachable!() };
    let SourceReadStageState::Answered { answer } =
        &revision.episode.source_reads.get(SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory)).unwrap().state
    else {
        unreachable!()
    };
    let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = answer.as_ref() else { unreachable!() };
    assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
    assert_eq!(answer.basis, revision.episode.first);
    assert!(
        revision.inputs.iter().all(|reference| reference.capture_ref() == answer.result || reference == &answer.basis)
    );
    assert!(revision.episode.recovery.is_none());
    match case {
        QueryCompilationFollowupCase::Exact
        | QueryCompilationFollowupCase::Partial
        | QueryCompilationFollowupCase::LargeUnrelated => {
            let QueryCompilationSelection::Observed { observation, counters } = &answer.selection else { panic!() };
            assert_eq!(counters.compilations, Counter::new(9_007_199_254_740_993));
            assert_eq!(observation.capture_ref(), answer.result);
            assert!(revision.inputs.contains(observation));
        }
        QueryCompilationFollowupCase::Changed => {
            assert_eq!(answer.selection, QueryCompilationSelection::IncarnationChanged)
        }
        _ => assert_eq!(answer.selection, QueryCompilationSelection::NotObserved),
    }
    if case == QueryCompilationFollowupCase::Partial {
        assert_eq!(answer.source_state, culprit_model::SourceState::Partial)
    }
    if case == QueryCompilationFollowupCase::Unavailable {
        assert_eq!(answer.source_state, culprit_model::SourceState::Unavailable)
    }
}

#[test]
fn a_focused_compilation_page_stages_its_native_row_and_revalidates_it_at_completion() {
    let roster = culprit_portable_roster::builtin_roster();
    let original = query_compilation_followup_original();
    let (closed, rows) = query_compilation_followup_result(
        &original.source,
        &original.records,
        &original.focus,
        &original.execution,
        QueryCompilationFollowupCase::Exact,
    );
    let snapshot = closed.observation.snapshot().unwrap();
    let header = closed.observation.source_read_header().unwrap();
    let mut execution = header.execution.as_ref().clone();
    execution.observed_until.clone_from(&execution.observed_from);
    let mut open = closed.clone();
    open.observation = SourceObservation::paged_source_read(
        PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: snapshot.sources.iter().map(|coverage| coverage.source.clone()).collect(),
        },
        original.focus.question,
        header.focus_key.clone(),
        execution,
    );
    let capture = CaptureIdentity { observation_id: "focused-compilation-page".into(), revision: None };
    let [row] = rows.as_slice() else { panic!("one native compilation") };
    let staged =
        ExportedRecord::new_in(&open, &capture, row.clone(), roster.require(&open.target.engine()).unwrap()).unwrap();
    assert!(!open.observation.covers_request());
    let completed =
        open.completed(SourceCompletion::source_read(snapshot.clone(), header.execution.clone())).unwrap().unwrap();
    assert_eq!(completed, closed);
    assert_eq!(
        ExportedRecord::new_in(&completed, &capture, row.clone(), roster.require(&completed.target.engine()).unwrap())
            .unwrap(),
        staged
    );
    let SourceObservation::PagedSnapshot { scope, .. } = &mut open.observation else { unreachable!() };
    *scope = None;
    assert!(
        ExportedRecord::new_in(&open, &capture, row.clone(), roster.require(&open.target.engine()).unwrap()).is_err()
    );
}
