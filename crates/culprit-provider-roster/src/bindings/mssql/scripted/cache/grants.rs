use super::*;
use culprit_model::workload::StatementOrigin;
use culprit_mssql::{dataset::MssqlDataset, row::invalid_data};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};
use native::{grant_authority, grant_columns, grant_platform, grant_statistics};

type Batch = scripted::StreamReply<ReadBatch<NativeRow>>;
fn batch(row: NativeRow, complete: bool) -> Batch {
    Ok(ReadBatch { rows: vec![row], complete })
}
fn grant_row() -> NativeRow {
    native::grant_row()
}
fn identity() -> NativeRow {
    grant_authority("2020-01-01T06:02:01Z")
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::StatementGrants,
        ))),
        budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 100_000, ..Default::default() },
    }
}
fn fixture_source(available: bool, batches: Vec<Batch>, after: NativeRow) -> (Source, Arc<ReadTrace>) {
    fixture_with_options(available, batches, after, false, SourceShutdown::Quiescent)
}
fn fixture_with_options(
    available: bool,
    batches: Vec<Batch>,
    after: NativeRow,
    pause: bool,
    shutdown: SourceShutdown,
) -> (Source, Arc<ReadTrace>) {
    fixture_with_authority(available, batches, grant_authority("2020-01-01T06:02:00Z"), after, pause, shutdown)
}
fn fixture_with_authority(
    available: bool,
    batches: Vec<Batch>,
    before: NativeRow,
    after: NativeRow,
    pause_batches: bool,
    shutdown: SourceShutdown,
) -> (Source, Arc<ReadTrace>) {
    let mut replies = vec![
        Ok(vec![grant_platform()]),
        Ok(vec![before]),
        Ok(vec![native::pressure()]),
        Ok(vec![grant_columns(available)]),
    ];
    if available {
        replies.push(Ok(vec![native::pressure()]));
    }
    replies.push(Ok(vec![after]));
    let script = StreamScript {
        replies,
        batches,
        pause_batches,
        unconfirmed_shutdown: shutdown == SourceShutdown::Unconfirmed,
        ..Default::default()
    };
    bind(&request(), script)
}

#[tokio::test]
async fn native_rows_stream_once_and_only_drained_final_counts_can_complete_coverage() {
    let row = grant_row();
    let second = replace(
        &row,
        &[("plan_generation_num", Val::Int(2)), ("text_prefix", Val::Text("SELECT /* culprit */ 1".into()))],
    );
    let (mut source, trace) = fixture_source(true, vec![batch(row, false), batch(second, true)], identity());
    assert_eq!(source.query_count(), 0, "factory construction performs no native reads");
    let initial = source.describe().await.unwrap();
    assert!(matches!(initial.observation, SourceObservation::PagedSnapshot { header: None, scope: None, .. }));
    assert!(!initial.observation.covers_request());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("first page")
    };
    assert_eq!(records.len(), 1);
    assert_eq!(next_cursor.as_deref(), Some("1"));
    assert!(source.finish().await.is_err(), "provisional rows cannot establish final coverage");
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, Some("1")).await.unwrap()
    else {
        panic!("final page")
    };
    assert!(next_cursor.is_none());
    let TelemetryRecord::Operational(value) = &records[0] else { panic!("operational record") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlStatementGrants(grants),
    )) = &value.body
    else {
        panic!("grant record")
    };
    assert_eq!(grants.context.origin, StatementOrigin::Culprit, "raw overhead evidence remains present");
    assert_eq!(trace.stream_count(), 1, "every page belongs to one native statement rather than a repeated DMV scan");
    let stream_call = trace.calls().into_iter().find(|call| call.sql.contains("qs.plan_handle")).unwrap();
    assert_eq!(stream_call.limit, 100_001);
    let completion = source.finish().await.unwrap();
    let completed = initial.completed(completion).unwrap().unwrap();
    let snapshot = completed.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 2);
    assert_eq!(snapshot.sources[0].records, 2);
    assert!(completed.observation.covers_request());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn absent_native_columns_produce_not_applicable_coverage_without_running_a_stream() {
    let (mut source, trace) = fixture_source(false, vec![], identity());
    let initial = source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("empty page")
    };
    assert!(records.is_empty());
    assert!(next_cursor.is_none());
    assert_eq!(trace.stream_count(), 0);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let source = &completed.observation.snapshot().unwrap().sources[0];
    assert_eq!(source.state, culprit_model::coverage::SourceState::NotApplicable);
    assert_eq!(source.records, 0);
}

#[tokio::test]
async fn late_native_errors_and_invalid_cursors_prevent_completion_and_new_reads() {
    let second = replace(&grant_row(), &[("plan_generation_num", Val::Int(2))]);
    let (mut source, trace) = fixture_with_options(
        true,
        vec![batch(grant_row(), false), batch(second, false), Err(ScriptError::Source(invalid_data()))],
        identity(),
        false,
        SourceShutdown::Unconfirmed,
    );
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert!(source.read_page(TelemetryStream::OperationalSamples, Some("1")).await.is_err());
    let calls = source.query_count();
    assert!(source.finish().await.is_err());
    assert!(source.read_page(TelemetryStream::OperationalSamples, Some("1")).await.is_err());
    assert_eq!(source.query_count(), calls);
    assert_eq!(trace.stream_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    let (mut invalid, trace) = fixture_source(true, vec![], identity());
    invalid.describe().await.unwrap();
    assert!(invalid.read_page(TelemetryStream::OperationalSamples, Some("1")).await.is_err());
    assert_eq!(trace.stream_count(), 0);
}

#[tokio::test]
async fn a_different_physical_database_cannot_certify_even_a_drained_stream() {
    let changed = replace(&identity(), &[("physical_incarnation", Val::Text("another-physical-guid".into()))]);
    let (mut source, _) = fixture_source(true, vec![batch(grant_row(), true)], changed);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Changed));
}

#[tokio::test]
async fn unknown_local_grant_owner_keeps_raw_entries_and_partial_coverage_without_a_target_namespace() {
    let before = replace(&grant_authority("2020-01-01T06:02:00Z"), &[("replica_id", Val::Null)]);
    let after = replace(&grant_authority("2020-01-01T06:02:01Z"), &[("replica_id", Val::Null)]);
    let native = grant_row();
    let expected = grant_statistics(native.clone());
    let (mut source, _) =
        fixture_with_authority(true, vec![batch(native, true)], before, after, false, SourceShutdown::Quiescent);
    let initial = source.describe().await.unwrap();
    assert_eq!(initial.source, culprit_mssql_host::native::sources::GRANTS.name);
    assert!(matches!(initial.partition, SourcePartition::InstanceLocal { member: None, epoch: None }));
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("native grant page")
    };
    assert!(next_cursor.is_none());
    let TelemetryRecord::Operational(row) = &records[0] else { panic!("operational grant") };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::MssqlStatementGrants(grant),
    )) = &row.body
    else {
        panic!("cached grant")
    };
    assert_eq!(grant.as_ref(), &expected, "unknown ownership does not erase or synthesize native measurements");
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    let coverage = &completed.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, culprit_model::coverage::SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_readable_copy_answers_for_its_own_cache() {
    let [before, after] = ["2020-01-01T06:02:00Z", "2020-01-01T06:02:01Z"]
        .map(|at| replace(&grant_authority(at), &[("updateability", Val::Text("READ_ONLY".into()))]));
    let batches = vec![batch(grant_row(), true)];
    let (mut source, _) = fixture_with_authority(true, batches, before, after, false, SourceShutdown::Quiescent);
    let initial = source.describe().await.unwrap();
    assert!(matches!(initial.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    let CollectionRead::Page { records, .. } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("the grants of the copy")
    };
    assert_eq!(records.len(), 1);
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert!(completed.observation.covers_request() && completed.partition_is_consistent());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn local_grant_ownership_does_not_expand_the_existing_platform_policy_or_guess_a_role() {
    let without_role = replace(&grant_authority("2020-01-01T06:02:00Z"), &[("updateability", Val::Null)]);
    let (mut source, trace) =
        fixture_with_authority(true, vec![], without_role.clone(), without_role, false, SourceShutdown::Quiescent);
    assert!(source.describe().await.is_err());
    assert_eq!(trace.calls().len(), 2);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let script = StreamScript {
        replies: vec![Ok(vec![instance_metadata()]), Ok(vec![instance_epoch(100)]), Ok(vec![database_context(3)])],
        ..Default::default()
    };
    let (mut source, trace) = bind(&request(), script);
    let error = source.describe().await.unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
    assert_eq!(trace.calls().len(), 3);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn retiring_a_page_future_requires_native_close_before_any_more_work() {
    let (mut source, trace) = fixture_with_options(true, vec![], identity(), true, SourceShutdown::Unconfirmed);
    source.describe().await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(1),
            source.read_page(TelemetryStream::OperationalSamples, None)
        )
        .await
        .is_err()
    );
    assert_eq!(trace.stream_count(), 1);
    let reads = source.query_count();
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), reads);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(trace.close_count(), 1);
}
