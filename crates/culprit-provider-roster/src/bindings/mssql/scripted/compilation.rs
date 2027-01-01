//! Exercise the native Query Store reader and the host's source-read binding against the original request.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};

use super::*;
use crate::mssql::captures::{LogicalBinding, bind_activity_point};
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, error_detail::CollectionStop, plan::digest,
    time::SourceContinuity,
};
use culprit_mssql_host::native::LogicalRead::QueryCompilation;
use culprit_protocol::{
    ActivityPopulation, ActivitySnapshotDescription, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef,
    LocalResourceReadScope, NativeReadContext, SourcePartition, SourceShutdown, TelemetryStream,
};
use scripted::compilation::{self, FIRST, LAST, Script, authority};
mod after_a_wait;
pub(in crate::bindings::mssql) mod selected;

pub(super) fn original_focus() -> ActivityRequestFocus {
    original_wait().focus
}

/// The poll that saw a request wait to be compiled, as it was stored.
struct OriginalWait {
    source: CollectionDescription,
    row: ExportedRecord,
    focus: ActivityRequestFocus,
}

fn original_wait() -> OriginalWait {
    let (context, point) = compilation::original_waiter();
    let original = bind_activity_point(point);
    let at = &context.observed_from;
    let epoch = context.partition.native_epoch().unwrap().to_owned();
    let sessions = culprit_core::source_id::SESSIONS;
    let source = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: sessions.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            database_writable: context.database_writable,
            epoch: Some(epoch.clone()),
            at: at.clone(),
            observed_from: at.clone(),
            observed_until: at.clone(),
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            scope: culprit_model::MeasurementScope::Database,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed(sessions.into(), 1, true),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "original-compiler-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "sealed-compiler-wait".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::from(original.clone()),
        culprit_portable_roster::builtin_roster().require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(&source, &digest(b"original compiler wait manifest"), &exported, 0).unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: context.database_writable,
        source: source.source.clone(),
        epoch: Some(epoch),
        original_observed_at: at.clone(),
        statement_identity: original.statement_identity.clone(),
        original,
    };
    OriginalWait { source, row: exported, focus }
}

fn bind(script: Script, request: &CollectionRequest) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    let (binding, focus) = LogicalBinding::admit(request, QueryCompilation).unwrap();
    let (native, trace) = script.capture(&request.budget, focus);
    (Box::new(culprit_read::SnapshotSource::new(native, binding, request).unwrap()), trace)
}

fn request() -> CollectionRequest {
    let original = original_focus();
    let context = NativeReadContext {
        target: original.target.clone(),
        partition: original.partition.clone(),
        database_writable: original.database_writable,
        observed_from: original.original_observed_at.clone(),
        observed_until: original.original_observed_at.clone(),
    };
    let prerequisite = prerequisite(&original);
    CollectionRequest {
        subject: CollectionSubject::Database,
        budget: CollectionBudget::default(),
        selection: CollectionSelection::SourceRead {
            focus: Box::new(SourceReadFocus {
                basis: Box::new(original.parent),
                target: original.target,
                question: SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory),
                prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::CompilationAdmission {
                    observation: Box::new(prerequisite),
                }),
            }),
            execution: Box::new(LocalResourceReadScope::from_context(&context).unwrap().into()),
        },
    }
}
pub(crate) fn question() -> (CollectionRequest, scripted::StreamScript) {
    (request(), Script::default().stream())
}
fn prerequisite(original: &ActivityRequestFocus) -> DiagnosticEvidenceRef {
    let roster = culprit_portable_roster::builtin_roster();
    let waiter = CompilerWaiterObservation { observed_at: FIRST.into(), request: original.original.clone() };
    let source_name = culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id.to_owned();
    let native = culprit_core::Observation::sample(
        source_name.clone(),
        waiter.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::CompilerWaiter(Box::new(waiter)),
        )),
    );
    let source = CollectionDescription {
        target: original.target.clone(),
        partition: original.partition.clone(),
        source: source_name.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                records: 1,
                observed_from: FIRST.into(),
                observed_until: FIRST.into(),
                sources: vec![StateSourceCoverage::observed(source_name, 1, false)],
            },
            crate::mssql::MssqlFact::FocusedCompilationAdmissionScope {
                result: Box::new(ActivityCompilationAdmissionFocusResult {
                    focus: original.clone(),
                    observed_from: FIRST.into(),
                    observed_until: FIRST.into(),
                    source: FocusSourceState::Matched,
                    membership: CompilationAdmissionMembership::Observed,
                    gateways: 0,
                    waiters: None,
                }),
            },
        ),
    };
    let capture = CaptureIdentity {
        observation_id: "protocol-only-original-compiler-context".into(),
        revision: Some(CaptureRevision {
            outbox_id: "native-unit-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        }),
    };
    let row = ExportedRecord::new_in(
        &source,
        &capture,
        TelemetryRecord::Operational(native),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    DiagnosticEvidenceRef::from_export(&source, &digest(b"protocol-context-manifest"), &row, 0).unwrap()
}
fn source(before: NativeRow, after: NativeRow, shutdown: SourceShutdown) -> (Box<TelemetrySource>, Arc<ReadTrace>) {
    bind(Script { before, after, shutdown, ..Default::default() }, &request())
}

#[tokio::test]
async fn qualified_source_read_preserves_logical_namespace_and_existing_seven_query_held_lifecycle() {
    let request = request();
    let (mut source, trace) = source(authority(FIRST), authority(LAST), SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
    let initial = source.describe().await.unwrap();
    assert_eq!(source.query_count(), 3);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(initial.partition, SourcePartition::Target);
    assert!(initial.observation.execution_context().unwrap().has_qualified_local_owner());
    assert!(initial.matches_request(&request).is_ok());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let TelemetryRecord::Operational(row) = &records[0] else { panic!() };
    assert!(matches!(
        row.body,
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlQueryCompilation(_)
        ))
    ));
    let completion = source.finish().await.unwrap();
    let final_source = initial.completed(completion).unwrap().unwrap();
    assert!(matches!(
        final_source.observation,
        SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(_)), scope: Some(_), .. }
    ));
    assert!(final_source.matches_request(&request).is_ok());
    let data = final_source.snapshot_read_context().unwrap();
    assert_eq!(data.partition, SourcePartition::Target);
    assert_eq!(data.database_writable, None);
    assert_eq!(source.query_count(), 7);
    assert_eq!(trace.stream_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_initial_member_database_process_or_updateability_never_reaches_layout_resources_or_body() {
    for (field, value) in [
        ("replica_id", Val::Text("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into())),
        ("physical_incarnation", Val::Text("99999999-1111-2222-3333-444444444444".into())),
        ("incarnation", Val::Text("88888888-1111-2222-3333-444444444444".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("local_process_id", Val::Int(12)),
    ] {
        let before = replace(&authority(FIRST), &[(field, value)]);
        let (mut source, trace) = source(before, authority(LAST), SourceShutdown::Quiescent);
        assert_eq!(
            CollectionStop::from_error(&source.describe().await.unwrap_err()),
            CollectionStop::SourceChanged,
            "{field}"
        );
        assert_eq!(source.query_count(), 2, "{field}: only edition and initial native authority");
        assert_eq!(trace.stream_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_owner_change_withholds_all_provisional_rows_and_preserves_uncertain_shutdown() {
    let after = replace(
        &authority(LAST),
        &[("physical_incarnation", Val::Text("77777777-1111-2222-3333-444444444444".into()))],
    );
    let (mut source, _) = source(authority(FIRST), after, SourceShutdown::Unconfirmed);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
}

#[tokio::test]
async fn terminal_initial_failure_has_no_followup_native_read_or_fallback() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut] {
        let (mut source, trace) = bind(Script { initial_stop: Some(stop), ..Default::default() }, &request());
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        assert_eq!(source.query_count(), 2);
        assert_eq!(trace.stream_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[test]
fn undeclared_recipe_refuses_the_source_question_without_native_construction_work() {
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).declared_source(row("mssql.statement-grants"), &request(), None).is_err());
    assert!(trace.calls().is_empty());
}

#[tokio::test]
async fn compilation_capture_streams_retained_lifetime_totals_through_the_shared_decoder() {
    let roster = culprit_portable_roster::builtin_roster();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        budget: CollectionBudget::default(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
    };
    let (mut source, trace) = bind(Script::default(), &request);
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("compilation page")
    };
    assert!(next_cursor.is_none());
    let TelemetryRecord::Operational(record) = &records[0] else { panic!("operational record") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlQueryCompilation(compilation),
    )) = &record.body
    else {
        panic!("compilation")
    };
    assert_eq!(record.key, compilation.key().unwrap());
    assert_eq!(
        compilation.identity,
        culprit_mssql::query_store::identity::query_identity(&compilation::row()).unwrap()
    );
    assert_eq!(compilation.compilations, Counter::new(9_007_199_254_740_993));
    assert_eq!(compilation.memory.unwrap().maximum_kb, Some(16384.0));
    let exported = ExportedRecord::new_in(
        &initial,
        &CaptureIdentity { observation_id: "fixture".into(), revision: None },
        records[0].clone(),
        roster.require(&initial.target.engine()).unwrap(),
    )
    .unwrap();
    assert!(serde_json::to_string(&exported).unwrap().contains("9007199254740993"));
    assert_eq!(trace.stream_count(), 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(
        completed.observation.snapshot().unwrap().sources[0].source,
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn compilation_capture_preserves_stage_timings_and_distinguishes_incarnation_qualifiers() {
    let base = replace(
        &compilation::row(),
        &[("last_compile_duration", Val::Int(9_007_199_254_740_993)), ("last_bind_cpu_time", Val::Int(i64::MAX))],
    );
    let variants = [
        ("context_settings_id", Val::Int(6)),
        ("object_id", Val::Int(1999)),
        ("query_hash", Val::Text("FEDCBA9876543210".into())),
        ("query_initial_compile_at", Val::Text("2020-01-01T06:00:01Z".into())),
    ];
    let mut rows = vec![base.clone()];
    for (column, value) in &variants {
        rows.push(replace(&base, &[(column, value.clone())]));
    }
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        budget: CollectionBudget::default(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))),
    };
    let script = scripted::StreamScript {
        replies: vec![
            Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
            Ok(vec![authority(FIRST)]),
            Ok(vec![super::query_store::clock_row(true, FIRST)]),
            Ok(vec![super::query_store::azure_pressure_row()]),
            Ok(vec![super::query_store::azure_pressure_row()]),
            Ok(vec![NativeRow::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]),
            Ok(vec![authority(LAST)]),
            Ok(vec![super::query_store::clock_row(true, LAST)]),
        ],
        batches: vec![Ok(culprit_read::ReadBatch { rows, complete: true })],
        generation: Some(1),
        ..Default::default()
    };
    let (driver, _) = script.provider("fixture.invalid", 1433).unwrap();
    let mut source = MssqlBinding::bind(driver).telemetry_source(crate::TelemetryRequest::Ordinary(&request)).unwrap();
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("compilation page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 5);
    let mut keys = Vec::with_capacity(5);
    for (index, record) in records.iter().enumerate() {
        let TelemetryRecord::Operational(observation) = record else { panic!("operational record") };
        assert!(observation.is_valid());
        assert_eq!(observation.source.as_str(), culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id);
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::mssql::MssqlFact::MssqlQueryCompilation(compilation),
        )) = &observation.body
        else {
            panic!("compilation observation")
        };
        assert_eq!(observation.key, compilation.key().unwrap());
        assert_eq!(compilation.compilations, Counter::new(9_007_199_254_740_993));
        assert_eq!(compilation.timings.last_duration_us, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(compilation.timings.binding.last_cpu_us, Some(Counter::new(i64::MAX as u64)));
        if index > 0 {
            assert_ne!(observation.key, keys[0], "{} must distinguish query incarnations", variants[index - 1].0);
        }
        keys.push(observation.key.clone());
    }
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert_eq!(completed.observation.snapshot().unwrap().records, 5);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
