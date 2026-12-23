//! The actual streamed owner consumes controlled protocol rows; no durable parent/native cost is qualified.

use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::{MssqlAnswer, SourceReadAnswer};
use culprit_mssql::source_read::query_compilation::{
    QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
};
use culprit_protocol::query_definitions::NativeDefinitionIdentity;

use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::CollectionStop,
    identity::{NativeIdentity, NativePlanIdentity},
    plan::digest,
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
    time::{SourceContinuity, TelemetryInterval},
};
use culprit_mssql::query_store::compilation::Compilation;
use culprit_mssql::sql_parameter::SqlParameter as Parameter;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, QueryHistoryDescription,
    QueryHistoryPopulationBinding, SourcePartition, SourceShutdown, TelemetryStream,
};
use culprit_read::ReadBatch;

struct OriginalQuery {
    source: CollectionDescription,
    row: ExportedRecord,
    request: CollectionRequest,
}
fn original_query(query_id: &str) -> OriginalQuery {
    let roster = culprit_portable_roster::builtin_roster();
    let mut request = request();
    let CollectionSelection::SourceRead { focus, execution } = &mut request.selection else { panic!() };
    let mut query = Compilation::decode(&compilation::row()).unwrap().identity;
    query.query_id = query_id.into();
    let plan = NativePlanIdentity {
        plan_id: "7".into(),
        query: query.clone(),
        qualifiers: [("initial_compile_at".into(), query.qualifiers["initial_compile_at"].clone())].into(),
    };
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: SourcePartition::Target,
        source: culprit_core::source_id::QUERY_STORE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "11".into(),
                from: "2020-01-01T07:00:00Z".into(),
                until: "2020-01-01T08:00:00Z".into(),
            },
            acquisition_owner: Some(Box::new(NativeReadContext {
                target: focus.target.clone(),
                partition: execution.partition().clone(),
                database_writable: execution.database_writable(),
                observed_from: "2020-01-01T08:00:00Z".into(),
                observed_until: FIRST.into(),
            })),
            population_catalog: None,
            population_binding: QueryHistoryPopulationBinding::Unknown,
            waits: None,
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
                cohort: Some(NativeIdentity::new("query-store-execution-population").qualified("execution_type", "4")),
            },
            executions: culprit_model::Counter::new(1),
            metrics: vec![],
            page_server_reads: None,
            first_execution_at: None,
            last_execution_at: None,
        }),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    *focus.basis =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"selected-query-original-manifest"), &row, 0).unwrap();
    focus.prerequisite = SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { query });
    request.validate().unwrap();
    OriginalQuery { source, row, request }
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
    let roster = culprit_portable_roster::builtin_roster();
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "selected-query-result".into(),
            revision: original.row.capture.revision.clone(),
        },
        manifest_sha256: digest(b"selected-query-result-manifest"),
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
    let CollectionSelection::SourceRead { focus, .. } = &original.request.selection else { panic!() };
    let SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) = focus
        .answer_from_originals(
            &original.source,
            &original.row,
            source,
            &capture,
            &references.iter().zip(&exports).collect::<Vec<_>>(),
        )
        .unwrap()
    else {
        panic!("expected QueryCompilation")
    };
    *answer
}
fn assert_selected_call(trace: &ReadTrace, id: &str, limit: usize) {
    let calls = trace.calls();
    assert_eq!(calls.len(), 6, "four description reads, existing pressure admission, one body stream");
    let call = &calls[5];
    assert_eq!(call.sql, compilation::selected_sql());
    let [Parameter::Text(actual)] = call.parameters.as_slice() else { panic!("one typed native ID selector") };
    let expected = format!("<ids><id id=\"{id}\"/></ids>");
    assert_eq!(actual, &expected);
    assert_eq!(call.limit, limit);
}

#[tokio::test]
async fn original_query_reuses_selected_template_encoder_decoder_and_eight_read_owner() {
    let original = original_query("3");
    let (mut source, trace) =
        selected_source(&original.request, vec![batch(compilation::row(), true)], SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
    let initial = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 4);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert!(next_cursor.is_none());
    assert_selected_call(&trace, "3", original.request.budget.max_snapshot_rows as usize + 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(source.query_count(), 8);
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
async fn general_snapshot_and_compiler_gateway_history_keep_all_query_statement_and_limit() {
    let request = request();
    let (mut source, trace) =
        selected_source(&request, vec![batch(compilation::row(), true)], SourceShutdown::Quiescent);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    let call = &trace.calls()[5];
    assert_eq!(call.sql, compilation::snapshot_sql());
    assert!(
        matches!(call.parameters.as_slice(), [Parameter::Integer(limit)] if *limit == request.budget.max_snapshot_rows as i64 + 1)
    );
    assert_eq!(call.limit, request.budget.max_snapshot_rows as usize + 1);
    source.finish().await.unwrap();
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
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
    assert!(
        matches!(call.parameters.as_slice(), [Parameter::Integer(limit)] if *limit == request.budget.max_snapshot_rows as i64 + 1)
    );
    snapshot.finish().await.unwrap();
    assert_eq!(snapshot.query_count(), 8);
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
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn bigint_and_caller_row_bounds_remain_exact_and_foreign_query_rows_refuse() {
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
    source.describe().await.unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_err()),
        CollectionStop::RowLimit
    );
    assert_selected_call(&trace, "3", 2);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 6, "no final or replacement query after overflow");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let row = replace(&compilation::row(), &[("query_id", Val::Int(4))]);
    let (mut source, _) = selected_source(&original.request, vec![batch(row, true)], SourceShutdown::Quiescent);
    source.describe().await.unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unrepresentable_native_id_refuses_before_streaming_without_all_query_fallback() {
    let original = original_query("9223372036854775808");
    let (mut source, trace) = selected_source(&original.request, vec![], SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), 4);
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
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    let (mut source, trace) = selected_source(&original.request, vec![], SourceShutdown::Unconfirmed);
    source.describe().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert_eq!(source.query_count(), 4);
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
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}
