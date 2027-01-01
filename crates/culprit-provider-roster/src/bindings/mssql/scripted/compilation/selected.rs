//! The actual streamed owner consumes controlled protocol rows; no durable parent/native cost is qualified.

use crate::mssql::telemetry::{MssqlAnswer, SourceReadAnswer};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::source_read::query_compilation::{
    QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
};
use culprit_protocol::query_definitions::NativeDefinitionIdentity;

use culprit_mssql::dataset::MssqlDataset;

use super::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::CollectionStop,
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::digest,
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
    time::{SourceContinuity, TelemetryInterval},
};
use culprit_mssql::query_store::compilation::Compilation;
use culprit_mssql::sql_parameter::SqlParameter as Parameter;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, QueryHistoryDescription,
    QueryHistoryPopulationBinding, QueryIdGeneration, SourcePartition, SourceShutdown, TelemetryStream,
};
use culprit_read::ReadBatch;

struct OriginalQuery {
    source: CollectionDescription,
    row: ExportedRecord,
    request: CollectionRequest,
}
fn original_query(query_id: &str) -> OriginalQuery {
    let mut request = request();
    let mut query = Compilation::decode(&compilation::row()).unwrap().identity;
    query.query_id = query_id.into();
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { panic!() };
    let reader = NativeReadContext {
        target: focus.target.clone(),
        partition: execution.partition().clone(),
        database_writable: execution.database_writable(),
        observed_from: "2020-01-01T08:00:00Z".into(),
        observed_until: FIRST.into(),
    };
    let hour = ["2020-01-01T07:00:00Z", "2020-01-01T08:00:00Z"];
    let FailedRun { source, row } = FailedRun::of(query, QueryIdGeneration::InTarget, hour, reader);
    ask_about(&source, &row, &mut request);
    OriginalQuery { source, row, request }
}

/// A run that Query Store saved as failed, and the capture of its hour.
pub(in crate::bindings::mssql) struct FailedRun {
    pub source: CollectionDescription,
    pub row: ExportedRecord,
}
impl FailedRun {
    /// The hour belongs to the database, and `reader` says on which server somebody read it.
    pub fn of(
        query: NativeQueryIdentity,
        query_ids: QueryIdGeneration,
        [from, until]: [&str; 2],
        reader: NativeReadContext,
    ) -> Self {
        let roster = culprit_portable_roster::builtin_roster();
        let plan = NativePlanIdentity {
            plan_id: "7".into(),
            query: query.clone(),
            qualifiers: [("initial_compile_at".into(), query.qualifiers["initial_compile_at"].clone())].into(),
        };
        let source = CollectionDescription {
            target: reader.target.clone(),
            partition: SourcePartition::Target,
            source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::QueryHistory(QueryHistoryDescription {
                interval: TelemetryInterval { native_id: "11".into(), from: from.into(), until: until.into() },
                recording: culprit_protocol::IntervalRecording::Throughout,
                query_ids,
                acquisition_owner: Some(Box::new(reader)),
                population_catalog: None,
                population_binding: QueryHistoryPopulationBinding::Unknown,
                waits: None,
                unlisted: vec![],
                dimensions: Default::default(),
                native_properties: Default::default(),
            }),
        };
        let row = ExportedRecord::new_in(
            &source,
            &CaptureIdentity {
                observation_id: "selected-query-original".into(),
                revision: Some(CaptureRevision {
                    outbox_id: "protocol-fixture".into(),
                    owner_epoch: "1".into(),
                    sequence: "1".into(),
                }),
            },
            TelemetryRecord::QueryRuntime(RuntimeMeasurement {
                key: NativeMeasurementKey {
                    native: NativeIdentity::new("101").qualified("plan_id", "7").qualified("execution_type", "4"),
                    references: StatementReferences {
                        query: Some(NativeDefinitionReference {
                            native: query.native(),
                            definition_id: Some(query.definition_id(&source).unwrap()),
                        }),
                        plan: Some(NativeDefinitionReference {
                            native: plan.native(),
                            definition_id: Some(plan.definition_id(&source).unwrap()),
                        }),
                    },
                    cohort: Some(
                        NativeIdentity::new("query-store-execution-population").qualified("execution_type", "4"),
                    ),
                },
                executions: culprit_model::Counter::new(1),
                metrics: vec![],
                page_server_reads: None,
                is_forced: None,
                first_execution_at: None,
                last_execution_at: None,
            }),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        Self { source, row }
    }
}
/// The question that the collector derives from this run.
pub(in crate::bindings::mssql) fn ask_about(
    source: &CollectionDescription,
    row: &ExportedRecord,
    request: &mut CollectionRequest,
) {
    let CollectionSelection::SourceRead { focus, .. } = &mut request.selection else { panic!() };
    let TelemetryRecord::QueryRuntime(run) = &row.record else { panic!("a run of a query") };
    let query = run.key.references.query.as_ref().unwrap().native.clone();
    let query = NativeQueryIdentity { query_id: query.id, qualifiers: query.qualifiers };
    *focus.basis =
        DiagnosticEvidenceRef::from_export(source, &digest(b"selected-query-original-manifest"), row, 0).unwrap();
    focus.prerequisite = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure {
        query,
        query_ids: source.query_history().unwrap().query_ids.clone(),
    });
    request.validate().unwrap();
}
type Batch = std::result::Result<ReadBatch<NativeRow>, ScriptError>;
fn batch(row: NativeRow, complete: bool) -> Batch {
    Ok(ReadBatch { rows: vec![row], complete })
}
fn selected_source(
    request: &CollectionRequest,
    batches: Vec<Batch>,
    shutdown: SourceShutdown,
) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    bind(Script { batches, shutdown, ..Default::default() }, request)
}
fn answer(
    original: &OriginalQuery,
    source: &CollectionDescription,
    records: Vec<TelemetryRecord>,
) -> QueryCompilationAnswer {
    let MssqlAnswer::QueryCompilation(answer) =
        stored_answer((&original.source, &original.row), &original.request, source, records)
    else {
        panic!("expected QueryCompilation")
    };
    *answer
}
/// The answer that the collector takes out of the stored rows.
pub(in crate::bindings::mssql) fn stored_answer(
    (parent, original): (&CollectionDescription, &ExportedRecord),
    request: &CollectionRequest,
    source: &CollectionDescription,
    records: Vec<TelemetryRecord>,
) -> MssqlAnswer {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "selected-query-result".into(),
            revision: original.capture.revision.clone(),
        },
        manifest_sha256: digest(b"selected-query-result-manifest").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let exports = records
        .into_iter()
        .map(|record| {
            ExportedRecord::new_in(source, &capture.capture, record, roster.require(&source.target.engine()).unwrap())
                .unwrap()
        })
        .collect::<Vec<_>>();
    let references = exports
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            DiagnosticEvidenceRef::from_export(source, &capture.manifest_sha256, row, ordinal as u32).unwrap()
        })
        .collect::<Vec<_>>();
    let CollectionSelection::SourceRead { focus, .. } = &request.selection else { panic!() };
    let SourceReadAnswer::Mssql(answer) = focus
        .answer_from_originals(parent, original, source, &capture, &references.iter().zip(&exports).collect::<Vec<_>>())
        .unwrap()
    else {
        panic!("a question to SQL Server")
    };
    answer
}
fn assert_selected_call(trace: &ReadTrace, id: &str, limit: usize) {
    let calls = trace.calls();
    assert_eq!(calls.len(), 5, "three description reads, existing pressure admission, one body stream");
    let call = &calls[4];
    assert_eq!(call.sql, compilation::selected_sql());
    let [Parameter::Text(actual)] = call.parameters.as_slice() else { panic!("one typed native ID selector") };
    let expected = format!("<ids><id id=\"{id}\"/></ids>");
    assert_eq!(actual, &expected);
    assert_eq!(call.limit, limit);
}

#[tokio::test]
async fn original_query_reuses_selected_template_encoder_decoder_and_its_owner() {
    let original = original_query("3");
    let (mut source, trace) =
        selected_source(&original.request, vec![batch(compilation::row(), true)], SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
    let initial = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 3);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(next_cursor.is_none());
    assert_selected_call(&trace, "3", original.request.budget.max_snapshot_rows as usize + 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(source.query_count(), 7);
    let answer = answer(&original, &completed, records);
    let QueryCompilationSelection::Observed { observation, counters } = &answer.selection else { panic!() };
    assert_eq!(observation.row_ordinal, 0, "position in this genuinely selected source stream");
    assert_eq!(counters.compilations, Counter::new(9_007_199_254_740_993));
    assert_eq!(counters.average_duration_us, 1500.5);
    assert_eq!(counters.reset, culprit_model::time::ResetMarker::Unknown);
    assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn an_export_reads_the_first_queries_of_query_store() {
    let request = request();
    let snapshot_request = CollectionRequest {
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
        ..request.clone()
    };
    let (mut snapshot, snapshot_trace) = bind(Script::default(), &snapshot_request);
    snapshot.describe().await.unwrap();
    snapshot.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let call = &snapshot_trace.calls()[5];
    assert_eq!(call.sql, compilation::snapshot_sql());
    assert!(call.parameters.is_empty());
    snapshot.finish().await.unwrap();
    assert_eq!(snapshot.query_count(), 9);
    assert_eq!(snapshot.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn empty_and_recycled_incarnations_keep_explicit_answer_gaps_without_fallback() {
    for changed in [false, true] {
        let original = original_query("3");
        let rows = if changed {
            vec![replace(
                &compilation::row(),
                &[("query_initial_compile_at", Val::Text("2020-01-01T06:00:01.1533333Z".into()))],
            )]
        } else {
            vec![]
        };
        let (mut source, trace) =
            selected_source(&original.request, vec![Ok(ReadBatch { rows, complete: true })], SourceShutdown::Quiescent);
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!()
        };
        assert!(next_cursor.is_none());
        assert_selected_call(&trace, "3", original.request.budget.max_snapshot_rows as usize + 1);
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
        let answer = answer(&original, &completed, records);
        assert_eq!(
            answer.selection,
            if changed {
                QueryCompilationSelection::IncarnationChanged
            } else {
                QueryCompilationSelection::NotObserved
            }
        );
        assert_eq!(
            answer.source_state,
            if changed {
                culprit_model::coverage::SourceState::Collected
            } else {
                culprit_model::coverage::SourceState::Empty
            }
        );
        assert_eq!(answer.unresolved, QueryCompilationGap::ALL);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_selected_query_keeps_its_exact_number_and_the_rows_that_fit_and_refuses_another_query() {
    let original = original_query(&i64::MAX.to_string());
    let row = replace(&compilation::row(), &[("query_id", Val::Int(i64::MAX))]);
    let (mut source, trace) = selected_source(&original.request, vec![batch(row, true)], SourceShutdown::Quiescent);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_selected_call(&trace, &i64::MAX.to_string(), original.request.budget.max_snapshot_rows as usize + 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut original = original_query("3");
    original.request.budget.max_snapshot_rows = 1;
    original.request.budget.page_rows = 1;
    let rows = vec![compilation::row(); 2];
    let (mut source, trace) =
        selected_source(&original.request, vec![Ok(ReadBatch { rows, complete: true })], SourceShutdown::Quiescent);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert_eq!((records.len(), next_cursor), (1, None));
    assert_selected_call(&trace, "3", 2);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let coverage = &completed.observation.snapshot().unwrap().sources[0];
    assert_eq!(
        (coverage.records, coverage.stopped),
        (1, Some(CollectionStop::RowLimit)),
        "it says that there are more"
    );
    assert!(!coverage.complete_scope);
    assert_eq!(source.query_count(), 7, "the end is checked as always, and nothing is read again");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let row = replace(&compilation::row(), &[("query_id", Val::Int(4))]);
    let (mut source, _) = selected_source(&original.request, vec![batch(row, true)], SourceShutdown::Quiescent);
    source.describe().await.unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unrepresentable_native_id_refuses_before_streaming_without_all_query_fallback() {
    let original = original_query("9223372036854775808");
    let (mut source, trace) = selected_source(&original.request, vec![], SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancellation_retirement_and_final_owner_change_preserve_failure_and_shutdown_without_more_work() {
    let original = original_query("3");
    let (mut source, _) = selected_source(
        &original.request,
        vec![Err(ScriptError::Stopped(CollectionStop::Cancelled))],
        SourceShutdown::Unconfirmed,
    );
    source.describe().await.unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_err()),
        CollectionStop::Cancelled
    );
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    let (mut source, trace) = selected_source(&original.request, vec![], SourceShutdown::Unconfirmed);
    source.describe().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(source.query_count(), 3);
    assert_eq!(trace.stream_count(), 0);
    let after = replace(
        &authority(LAST),
        &[("physical_incarnation", Val::Text("77777777-1111-2222-3333-444444444444".into()))],
    );
    let (mut source, _) =
        bind(Script { after, shutdown: SourceShutdown::Unconfirmed, ..Default::default() }, &original.request);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}
