use super::*;
use crate::resources::test_support::refusal;
use crate::{read::ReadResult, value::Val};
use culprit_model::{ActivityScopeBasis, SourceState, wait_resources::WaitResourceKind};
pub(crate) use culprit_mssql_knowledge::activity::reads::held::fixture::metadata;
use culprit_mssql_knowledge::activity::reads::held::fixture::{authority, details};
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_protocol::{SourcePartition, activity::ActivityPopulation};
use std::collections::VecDeque;
mod census;
mod replicas;
mod request_page_server_reads;

struct Call {
    sql: String,
    parameters: Vec<Parameter>,
    limit: usize,
}
struct FakeRead {
    replies: VecDeque<ReadResult<Vec<Rec>>>,
    calls: Vec<Call>,
    closed: u32,
    shutdown: SourceShutdown,
}
#[async_trait::async_trait]
impl SqlServerSession for FakeRead {
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, row_limit: usize) -> ReadResult<Vec<Rec>> {
        self.calls.push(Call { sql: sql.to_owned(), parameters, limit: row_limit });
        self.replies.pop_front().expect("unexpected native read")
    }
    fn queries(&self) -> u32 {
        self.calls.len() as u32
    }
    async fn close(&mut self) -> SourceShutdown {
        self.closed += 1;
        self.shutdown
    }
}

impl NativeRead for FakeRead {}
fn reader(replies: Vec<ReadResult<Vec<Rec>>>, identity: IdentityDetail) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead { replies: replies.into(), calls: Vec::new(), closed: 0, shutdown: SourceShutdown::Quiescent },
        ReadOptions { budget: CollectionBudget::default(), identity },
        "fixture.invalid".into(),
        1433,
    )
}
fn replace(row: &Rec, values: &[(&str, Val)]) -> Rec {
    Rec::of(
        &row.columns()
            .map(|(name, value)| {
                (name, values.iter().find(|(key, _)| *key == name).map(|(_, value)| value).unwrap_or(value).clone())
            })
            .collect::<Vec<_>>(),
    )
}
#[tokio::test]
async fn native_readable_replica_baselines_keep_their_actual_member_epoch_and_role_without_primary_inference() {
    let readonly = replace(&metadata(42), &[("updateability", Val::Text("READ_ONLY".into()))]);
    let context = ActivityContext::decode(&readonly, "fixture.invalid", 1433, IdentityDetail::Endpoint).unwrap();
    assert_eq!(context.writable, Some(false));
    let mut reader = reader(
        vec![Ok(vec![authority(&readonly)]), Ok(vec![readonly.clone()]), Ok(vec![authority(&readonly)])],
        IdentityDetail::AzureDatabase,
    );
    let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.snapshot.database_writable, Some(false));
    assert!(frame.snapshot.coverage.complete_scope);
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &frame.context.partition else {
        panic!()
    };
    assert_eq!(member.native.id, "91487244-730d-4b83-8e49-d482241c7288");
    assert_eq!(Some(epoch), frame.snapshot.epoch.as_ref());
    assert_eq!(reader.query_count(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
fn healthy(id: i64) -> Rec {
    replace(
        &metadata(id),
        &[
            ("elapsed_ms", Val::Int(100)),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}
fn idle(id: i64) -> Rec {
    replace(
        &metadata(id),
        &[
            ("request_id", Val::Null),
            ("request_generation", Val::Null),
            ("no_current_request", Val::Int(1)),
            ("scope_basis", Val::Int(2)),
            ("command", Val::Null),
            ("state", Val::Text("sleeping".into())),
            ("elapsed_ms", Val::Null),
            ("request_cpu_ms", Val::Null),
            ("request_logical_reads", Val::Null),
            ("request_physical_reads", Val::Null),
            ("request_writes", Val::Null),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("query_hash", Val::Null),
            ("sql_handle", Val::Null),
            ("statement_start", Val::Null),
            ("statement_end", Val::Null),
            ("request_database_id", Val::Null),
        ],
    )
}
fn xml_parameter(call: &Call) -> &str {
    match &call.parameters[0] {
        Parameter::Text(value) => value,
        _ => panic!("expected typed selectors"),
    }
}

fn baseline_reader(rows: Vec<Rec>) -> ActivityReader<FakeRead> {
    let after = authority(&replace(&metadata(0), &[("observed_at", Val::Text("2020-01-01T06:00:01Z".into()))]));
    let before = authority(&replace(&metadata(0), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]));
    reader(vec![Ok(vec![before]), Ok(rows), Ok(vec![after])], IdentityDetail::AzureDatabase)
}
async fn enriched(reader: &mut ActivityReader<FakeRead>) -> (ActivityDetailStatus, Vec<MssqlActivityPoint>) {
    let mut frame = reader.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).unwrap();
    let keys = frame.keys();
    let status = reader.enrich(&mut frame, &keys, false, 16 * 1024).await.unwrap();
    (status, crate::activity::census::redacted_points(frame.records))
}

#[tokio::test]
async fn live_and_baseline_share_all_request_facts_without_baseline_sql_enrichment() {
    let sql = "SELECT N'private-activity-canary' FROM dbo.orders";
    let rows = vec![metadata(42), healthy(99)];
    let mut interactive =
        reader(vec![Ok(rows.clone()), Ok(vec![details(99, "SELECT 1"), details(42, sql)])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    let session = live.census.rows.iter().find(|row| row.point.key.session.id == "42").unwrap();
    assert_eq!(live.census.rows.len(), 2);
    assert_eq!(session.sql.as_deref(), Some(sql));
    assert_eq!(interactive.session().closed, 1);
    let mut exporting = baseline_reader(rows);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2, "ordinary short requests are baseline evidence too");
    let row = frame.rows.iter().find(|row| row.key.session.id == session.point.key.session.id).unwrap();
    assert_eq!(row.request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
    assert_eq!(row.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(row.database, session.point.database);
    assert_eq!(row.command, session.point.command);
    assert_eq!(row.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert!(row.statement_identity.is_some());
    assert_eq!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    assert!(!format!("{:?}", frame.rows).contains("private-activity-canary"));
    assert_eq!(frame.snapshot.native_rows, 2);
    assert_eq!(frame.snapshot.coverage.records, 2);
    assert!(frame.snapshot.coverage.complete_scope);
    assert_eq!(frame.snapshot.population, ActivityPopulation::UserSessionsCurrentRequestsAndBlockers);
    assert_eq!(exporting.query_count(), 3);
    assert!(exporting.session().calls[2].sql.contains("WHERE sd.name=@culprit_catalog_current_name"));
    assert!(exporting.session().calls[2].sql.contains("@culprit_catalog_current_id int=DB_ID()"));
    assert!(!exporting.session().calls.iter().any(|call| call.sql.contains("sys.dm_exec_sql_text")));
    assert!(xml_parameter(&interactive.session().calls[1]).contains("session=\"99\""));
}
#[tokio::test]
async fn a_session_whose_cpu_time_overflowed_stays_in_the_list_without_it() {
    let overflowed = replace(&metadata(42), &[("request_cpu_ms", Val::Int(-2_147_483_000))]);
    let mut exporting = baseline_reader(vec![overflowed, healthy(99)]);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let row = frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let counters = row.request_counters.as_ref().unwrap();
    assert!(counters.cpu_ms.is_none() && counters.logical_reads.is_some());
    let coverage = &frame.snapshot.coverage;
    assert!(coverage.complete_scope, "every session is listed, so what isn't there is really absent");
    let [gap] = coverage.unread_counts.as_slice() else { panic!("{:?}", coverage.unread_counts) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("request_cpu_ms", 1, false));
}
#[tokio::test]
async fn idle_previous_batches_are_separate_from_the_metadata_baseline() {
    let last = "UPDATE dbo.orders SET status=N'previous-batch-canary'";
    let rows = vec![metadata(42), idle(55)];
    let mut interactive = reader(
        vec![Ok(rows.clone()), Ok(vec![details(42, "SELECT 1")]), Ok(vec![details(55, last)])],
        IdentityDetail::Endpoint,
    );
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    let sleeper = live.census.rows.iter().find(|row| row.point.key.session.id == "55").unwrap();
    assert_eq!(sleeper.sql.as_deref(), Some(last));
    assert!(sleeper.point.idle && sleeper.point.key.request.is_none());
    assert_eq!(sleeper.point.elapsed_ms, None, "a prior batch has no current-request elapsed time");
    assert_eq!(sleeper.point.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert_eq!(sleeper.point.session_counters.cpu_ms, Some(culprit_model::Counter::new(1000)));
    assert_eq!(interactive.session().calls[2].sql, sql::details(true, sql::QueryPolicy::Activity));
    let mut exporting = baseline_reader(rows);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    let sleeper = frame.rows.iter().find(|row| row.key.session.id == "55").unwrap();
    assert!(sleeper.idle && sleeper.key.request.is_none());
    assert_eq!(sleeper.open_transactions, Some(1));
    assert_eq!(sleeper.elapsed_ms, None);
    assert_eq!(sleeper.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert_eq!(sleeper.last_request_age_ms, Some(culprit_model::Counter::new(300_000)));
    assert_eq!(sleeper.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    assert!(sleeper.statement_identity.is_none());
    assert!(!format!("{:?}", frame.rows).contains("previous-batch-canary"));
    assert_eq!(exporting.query_count(), 3);
}
#[tokio::test]
async fn quiet_and_short_request_baselines_never_fetch_sql_or_drop_normal_rows() {
    for (row, expected) in [(replace(&metadata(42), &[("session_id", Val::Null)]), 0), (healthy(42), 1)] {
        let mut reader = baseline_reader(vec![row]);
        let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
        assert_eq!(frame.rows.len(), expected);
        assert_eq!(frame.snapshot.coverage.records, expected as u32);
        assert_eq!(reader.query_count(), 3);
        assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text")));
    }
}
#[tokio::test]
async fn native_identity_and_age_keep_local_ticks_without_treating_server_time_as_utc() {
    let mut reader = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::Endpoint);
    let frame = reader.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).unwrap();
    let row = &frame.records[0].facts;
    assert_eq!(frame.context.at, "2020-01-01T06:00:00.000000000Z");
    assert_eq!(row.key.session.generation, "2020-01-01T07:00:00.1533333");
    assert_eq!(row.key.request.as_ref().unwrap().generation, "2020-01-01T07:58:00.3066667");
    assert_eq!(row.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert_eq!(row.session_counters.logical_reads, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    for start in ["2020-01-01T08:00:01", "2020-01-01T08:00:00.0000001"] {
        let input = replace(&metadata(42), &[("transaction_start", Val::Text(start.into()))]);
        assert!(rows::record(&input).unwrap().unwrap().facts.transaction_age_ms.is_none());
    }
}
#[tokio::test]
async fn a_reused_request_or_advancing_statement_never_supplies_unowned_text() {
    let response = replace(&details(42, "SELECT N'wrong-statement-canary'"), &[("matched", Val::Int(0))]);
    let mut reader = reader(vec![Ok(vec![metadata(42)]), Ok(vec![response])], IdentityDetail::AzureDatabase);
    let (_, observations) = enriched(&mut reader).await;
    assert_eq!(observations[0].statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
}
#[tokio::test]
async fn sql_handles_and_offsets_allow_statements_without_query_hashes() {
    for hash in [Val::Null, Val::Text("0000000000000000".into())] {
        let metadata = replace(&metadata(42), &[("query_hash", hash), ("command", Val::Text("WAITFOR".into()))]);
        let mut reader = reader(
            vec![Ok(vec![metadata]), Ok(vec![details(42, "WAITFOR DELAY '00:00:10'")])],
            IdentityDetail::Endpoint,
        );
        let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
        assert_eq!(live.census.rows[0].sql.as_deref(), Some("WAITFOR DELAY '00:00:10'"));
        let selectors = xml_parameter(&reader.session().calls[1]);
        assert!(selectors.contains("handle=\"ABAB"));
        assert!(selectors.contains("begin=\"0\" end=\"-1\""));
    }
}
#[tokio::test]
async fn multiple_requests_on_one_session_keep_their_own_text_even_when_results_are_reordered() {
    let second = replace(
        &metadata(42),
        &[("request_id", Val::Int(1)), ("request_generation", Val::Text("2020-01-01T07:59:00".into()))],
    );
    let second_detail = replace(
        &details(42, "SELECT * FROM dbo.second_request"),
        &[("request_id", Val::Int(1)), ("request_generation", Val::Text("2020-01-01T07:59:00".into()))],
    );
    let mut reader = reader(
        vec![Ok(vec![metadata(42), second]), Ok(vec![second_detail, details(42, "SELECT * FROM dbo.first_request")])],
        IdentityDetail::AzureDatabase,
    );
    let (_, observations) = enriched(&mut reader).await;
    assert_eq!(observations.len(), 2);
    let text = format!("{observations:?}");
    assert!(text.contains("first_request") && text.contains("second_request"));
    assert_eq!(observations[0].key.request.as_ref().unwrap().id, "0");
}
#[tokio::test]
async fn null_request_counters_never_fall_back_to_session_lifetime_totals() {
    let input = replace(&metadata(42), &[("request_cpu_ms", Val::Null), ("request_logical_reads", Val::Int(0))]);
    let mut reader = reader(vec![Ok(vec![input]), Ok(vec![details(42, "SELECT 1")])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    let request = live.census.rows[0].point.request_counters.as_ref().unwrap();
    assert_eq!(request.cpu_ms, None);
    assert_eq!(request.logical_reads, Some(culprit_model::Counter::new(0)));
}
#[tokio::test]
async fn restricted_or_overflowed_activity_never_looks_like_a_clean_empty_database() {
    let restricted = replace(&metadata(42), &[("database_wide", Val::Int(0))]);
    let mut reader = reader(vec![Ok(vec![restricted])], IdentityDetail::Endpoint);
    let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert!(error.message.contains("GRANT VIEW DATABASE STATE"));
    assert_eq!(reader.session().closed, 1);
    let mut reader = super::tests::reader(vec![Ok(vec![metadata(42), metadata(43)])], IdentityDetail::Endpoint);
    reader.fixture_options_mut().budget.max_snapshot_rows = 1;
    let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(reader.session().calls[0].limit, 2);
}
#[tokio::test]
async fn optional_detail_failure_retains_metadata_with_explicit_unavailability() {
    let mut reader =
        reader(vec![Ok(vec![metadata(42)]), Err(refusal(ErrorCode::PermissionDenied, 300))], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    assert_eq!(
        live.census.rows[0].point.request_counters.as_ref().unwrap().logical_reads,
        Some(culprit_model::Counter::new(20))
    );
    assert!(live.census.rows[0].sql.is_none());
    assert_eq!(live.notes.len(), 1);
    assert_eq!(reader.session().closed, 1);
}
#[tokio::test]
async fn stopped_or_unconfirmed_reads_close_owned_work_and_never_return_fresh_live_counts() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::ByteLimit] {
        let mut reader = reader(vec![Ok(vec![metadata(42)]), Err(ReadError::Stopped(stop))], IdentityDetail::Endpoint);
        let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.session().closed, 1);
    }
    let mut reader =
        reader(vec![Ok(vec![replace(&metadata(42), &[("session_id", Val::Null)])])], IdentityDetail::Endpoint);
    reader.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
}
#[tokio::test]
async fn baseline_retains_other_database_context_and_unknown_owners_without_promoting_incidents() {
    let other =
        replace(&metadata(42), &[("scope_basis", Val::Int(5)), ("session_database", Val::Text("elsewhere".into()))]);
    let unknown = replace(
        &healthy(43),
        &[
            ("wait_type", Val::Text("ASYNC_DISKPOOL_LOCK".into())),
            ("wait_ms", Val::Int(40000)),
            ("blocking_session_id", Val::Int(-5)),
        ],
    );
    let mut reader = baseline_reader(vec![other, unknown]);
    let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    assert_eq!(frame.rows[0].scope, ActivityScopeBasis::OtherDatabase);
    assert!(frame.rows[1].wait.as_ref().unwrap().owners.iter().all(|owner| !owner.is_blocker()));
    for id in [-2, -3, -4, -5, -6] {
        let row = replace(&metadata(42), &[("blocking_session_id", Val::Int(id))]);
        let owner = rows::record(&row).unwrap().unwrap().facts.wait.unwrap().owners.remove(0);
        assert_eq!(owner.is_blocker(), id == -2 || id == -3);
    }
}
#[tokio::test]
async fn malformed_detail_sets_and_oversized_sql_do_not_replace_valid_metadata() {
    for (payload, expected_details, expected_reason) in [
        (
            replace(&details(42, "SELECT 1"), &[("source_bytes", Val::Int(999999))]),
            ActivityDetailStatus::Collected,
            PayloadUnavailable::Oversized,
        ),
        (
            replace(&details(99, "SELECT 1"), &[("matched", Val::Int(1))]),
            ActivityDetailStatus::Unavailable { code: ErrorCode::QueryFailed },
            PayloadUnavailable::SourceUnavailable,
        ),
    ] {
        let mut reader = reader(vec![Ok(vec![metadata(42)]), Ok(vec![payload])], IdentityDetail::AzureDatabase);
        let (actual_details, observations) = enriched(&mut reader).await;
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        assert_eq!(observations[0].statement, DefinitionPayload::Unavailable { reason: expected_reason });
        assert_eq!(actual_details, expected_details);
    }
}
#[tokio::test]
async fn duplicate_or_reused_native_identities_in_one_read_are_rejected() {
    for duplicate in
        [metadata(42), replace(&metadata(42), &[("session_generation", Val::Text("2020-01-01T07:01:00".into()))])]
    {
        let mut reader = reader(vec![Ok(vec![metadata(42), duplicate])], IdentityDetail::Endpoint);
        assert!(crate::live::collect_native_from(&mut reader, false).await.is_err());
        assert_eq!(reader.session().closed, 1);
    }
}
#[tokio::test]
async fn endpoint_projection_works_for_sql_server_without_azure_database_identity() {
    let row = replace(
        &metadata(42),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("major", Val::Int(12)),
            ("incarnation", Val::Null),
            ("physical_incarnation", Val::Null),
        ],
    );
    let mut reader = reader(vec![Ok(vec![row]), Ok(vec![details(42, "SELECT 1")])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    assert_eq!(
        reader.session().calls[0].sql,
        sql::metadata(IdentityDetail::Endpoint, page_server_reads::Availability::Unknown)
    );
    assert_eq!(reader.query_count(), 2);
}

#[tokio::test]
async fn source_representation_changes_start_a_new_activity_epoch() {
    let mut original = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::AzureDatabase);
    let original =
        original.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).unwrap();
    let changed = replace(&metadata(42), &[("compatibility_level", Val::Int(120))]);
    let mut changed = reader(vec![Ok(vec![changed])], IdentityDetail::AzureDatabase);
    let changed = changed.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).unwrap();
    assert_ne!(original.context.epoch, changed.context.epoch);
}

#[test]
fn native_sql_handles_preserve_variable_length_binary_values() {
    for length in [1, 44, 64] {
        let handle = "AB".repeat(length);
        let row = replace(&metadata(42), &[("sql_handle", Val::Text(handle.clone()))]);
        assert_eq!(rows::record(&row).unwrap().unwrap().current_locator().unwrap().handle(), handle);
    }
    for handle in [String::new(), "A".into(), "AZ".into(), "AB".repeat(65)] {
        let row = replace(&metadata(42), &[("sql_handle", Val::Text(handle))]);
        assert!(rows::record(&row).is_err());
    }
}

#[tokio::test]
async fn native_requests_without_a_statement_span_preserve_counters_without_fetching_sql() {
    for start in [Val::Int(-1), Val::Null] {
        let metadata = replace(
            &metadata(42),
            &[("statement_start", start), ("statement_end", Val::Int(-1)), ("command", Val::Text("EXECUTE".into()))],
        );
        let mut interactive = reader(vec![Ok(vec![metadata.clone()])], IdentityDetail::Endpoint);
        let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
        assert_eq!(live.census.rows.len(), 1);
        assert_eq!(
            live.census.rows[0].point.request_counters.as_ref().unwrap().cpu_ms,
            Some(culprit_model::Counter::new(10))
        );
        assert!(live.census.rows[0].sql.is_none());
        assert_eq!(interactive.query_count(), 1);
        let mut exporting = baseline_reader(vec![metadata]);
        let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
        assert_eq!(frame.rows.len(), 1);
        assert_eq!(frame.rows[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        assert_eq!(frame.rows[0].statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
        assert_eq!(exporting.query_count(), 3);
    }
}

#[tokio::test]
async fn an_observed_request_wins_over_a_later_absence_probe_without_attributing_ended_sql() {
    let metadata = replace(&metadata(42), &[("no_current_request", Val::Int(1))]);
    let ended = replace(&details(42, "SELECT N'ended-statement-canary'"), &[("matched", Val::Int(0))]);
    let mut interactive = reader(vec![Ok(vec![metadata.clone()]), Ok(vec![ended.clone()])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    assert_eq!(
        live.census.rows[0].point.request_counters.as_ref().unwrap().cpu_ms,
        Some(culprit_model::Counter::new(10))
    );
    assert_eq!(live.census.rows[0].point.command.as_deref(), Some("SELECT"));
    assert!(live.census.rows[0].sql.is_none());
    let mut exporting = baseline_reader(vec![metadata]);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert!(!frame.rows[0].idle && frame.rows[0].key.request.is_some());
    assert_eq!(frame.rows[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
    assert_eq!(frame.rows[0].statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
}

#[tokio::test]
async fn page_wait_targets_share_the_request_identity_without_inventing_a_holder_or_more_reads() {
    for (wait, kind) in [("PAGELATCH_EX", WaitResourceKind::MemoryPage), ("PAGEIOLATCH_SH", WaitResourceKind::PageIo)] {
        let row = replace(
            &metadata(42),
            &[
                ("wait_type", Val::Text(wait.into())),
                ("wait_resource", Val::Text("5:1:4144".into())),
                ("blocking_session_id", Val::Int(-5)),
                ("blocker_generation", Val::Null),
            ],
        );
        let sql = "SELECT id FROM dbo.orders";
        let mut interactive = reader(vec![Ok(vec![row.clone()]), Ok(vec![details(42, sql)])], IdentityDetail::Endpoint);
        let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
        let participant = &live.census.rows[0];
        let wait_info = participant.point.wait.as_ref().unwrap();
        let targets = &wait_info.identified_resources;
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, kind);
        assert_eq!(targets[0].native.id, "5:1:4144");
        assert_eq!(targets[0].native.qualifiers["source"], "sys.dm_exec_requests.wait_resource");
        assert!(wait_info.owners.iter().all(|owner| !owner.is_blocker()), "a waited-on page is not its holder");
        assert_eq!(participant.sql.as_deref(), Some(sql));
        let mut exporting = baseline_reader(vec![row]);
        let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
        let wait = frame.rows[0].wait.as_ref().unwrap();
        assert_eq!(&wait.identified_resources, targets);
        assert!(wait.owners.iter().all(|owner| !owner.is_blocker()));
        assert_eq!(interactive.query_count(), 2);
        assert_eq!(exporting.query_count(), 3);
    }
}

#[tokio::test]
async fn an_unidentified_page_stays_unknown_and_invalid_native_identifiers_cannot_complete_capture() {
    let row = replace(&metadata(42), &[("wait_type", Val::Text("PAGELATCH_EX".into())), ("wait_resource", Val::Null)]);
    let mut unknown = reader(vec![Ok(vec![row])], IdentityDetail::AzureDatabase);
    let frame = unknown.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).unwrap();
    assert!(frame.records[0].facts.wait.as_ref().unwrap().identified_resources.is_empty());
    for invalid in ["control\nidentifier".to_owned(), "x".repeat(513)] {
        let row = replace(
            &metadata(42),
            &[("wait_type", Val::Text("PAGELATCH_EX".into())), ("wait_resource", Val::Text(invalid))],
        );
        let mut reader = reader(vec![Ok(vec![row])], IdentityDetail::AzureDatabase);
        assert!(reader.observe_baseline().await.and_then(crate::activity::ActivityBaseline::into_complete).is_err());
        assert_eq!(reader.query_count(), 1);
    }
}

#[tokio::test]
async fn baseline_retains_prefix_and_permission_limited_positives_without_absence_authority() {
    let mut prefix = baseline_reader(vec![healthy(42), healthy(43)]);
    prefix.fixture_options_mut().budget.max_snapshot_rows = 1;
    let frame = crate::activity::census::capture(&mut prefix, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.rows[0].key.session.id, "42");
    assert_eq!(frame.snapshot.native_rows, 2);
    assert_eq!(frame.snapshot.coverage.records, 1);
    assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
    assert_eq!(frame.snapshot.coverage.stopped, Some(CollectionStop::RowLimit));
    assert!(!frame.snapshot.coverage.complete_scope);
    assert_eq!(prefix.session().calls[1].limit, 2);
    assert_eq!(prefix.query_count(), 3);
    let mut restricted = baseline_reader(vec![replace(&healthy(42), &[("database_wide", Val::Int(0))])]);
    let frame = crate::activity::census::capture(&mut restricted, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
    assert_eq!(frame.snapshot.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert!(!frame.snapshot.coverage.complete_scope);
}

#[tokio::test]
async fn baseline_does_not_invent_generations_or_known_transaction_counts_for_masked_rows() {
    let missing = replace(&healthy(42), &[("session_generation", Val::Null)]);
    let unknown_transactions = replace(&healthy(43), &[("open_transaction_count", Val::Null)]);
    let mut reader = baseline_reader(vec![missing, unknown_transactions]);
    let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.rows[0].key.session.id, "43");
    assert!(frame.rows[0].open_transactions.is_none());
    assert_eq!(frame.snapshot.native_rows, 2);
    assert!(!frame.snapshot.coverage.complete_scope);
}

#[tokio::test]
async fn a_forty_second_native_lock_wait_is_retained_without_a_visible_owner_or_optional_reads() {
    let row = replace(
        &metadata(42),
        &[("elapsed_ms", Val::Int(40_000)), ("blocking_session_id", Val::Int(0)), ("blocker_generation", Val::Null)],
    );
    let mut reader = baseline_reader(vec![row]);
    let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
    let row = &frame.rows[0];
    assert_eq!(row.waiting_on_lock, Some(true));
    assert_eq!(row.elapsed_ms, Some(culprit_model::Counter::new(40_000)));
    assert_eq!(row.wait.as_ref().unwrap().elapsed_ms, Some(culprit_model::Counter::new(40_000)));
    assert!(row.wait.as_ref().unwrap().owners.is_empty());
    assert!(matches!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
    assert_eq!(reader.query_count(), 3);
    assert!(reader.session().calls.iter().all(|call| !call.sql.contains("sys.dm_exec_sql_text")
        && !call.sql.contains("sys.dm_db_page_info")
        && !call.sql.contains("sys.dm_tran_locks")));
}

#[test]
fn native_latches_and_untracked_owners_do_not_become_sql_lock_verdicts() {
    for wait_type in [Val::Null, Val::Text("PAGELATCH_EX".into()), Val::Text("EXTENSION_FUTURE".into())] {
        let row = replace(
            &metadata(42),
            &[("wait_type", wait_type), ("blocking_session_id", Val::Int(-5)), ("blocker_generation", Val::Null)],
        );
        let row = rows::record(&row).unwrap().unwrap();
        assert!(row.facts.waiting_on_lock.is_none());
        assert!(matches!(row.facts.wait.as_ref().unwrap().owners[0], ActivityWaitOwner::Unknown { .. }));
    }
}

#[tokio::test]
async fn baseline_final_identity_clock_and_terminal_read_failures_cannot_commit_a_fresh_frame() {
    for after in [
        replace(&authority(&metadata(0)), &[("physical_incarnation", Val::Text("new-source".into()))]),
        replace(&authority(&metadata(0)), &[("observed_at", Val::Text("2020-01-01T05:59:59Z".into()))]),
    ] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        reader.fixture_session_mut().replies.pop_back();
        reader.fixture_session_mut().replies.push_back(Ok(vec![after]));
        let error = crate::activity::census::capture(&mut reader, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(reader.query_count(), 3);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        reader.fixture_session_mut().replies.pop_back();
        reader.fixture_session_mut().replies.push_back(Err(ReadError::Stopped(stop)));
        let error = crate::activity::census::capture(&mut reader, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.query_count(), 3);
        assert!(reader.session().replies.is_empty());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_optional_authority_retains_native_actors_but_cannot_authorize_focus_or_absence() {
    for before in [true, false] {
        let mut reader = baseline_reader(vec![healthy(42)]);
        let denied = Err(refusal(ErrorCode::PermissionDenied, 300));
        if before {
            reader.fixture_session_mut().replies.pop_front();
            reader.fixture_session_mut().replies.push_front(denied);
        } else {
            reader.fixture_session_mut().replies.pop_back();
            reader.fixture_session_mut().replies.push_back(denied);
        }
        let frame = crate::activity::census::capture(&mut reader, None).await.unwrap();
        assert_eq!(frame.rows.len(), 1);
        assert!(frame.snapshot.epoch.is_none());
        assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
        assert_eq!(frame.snapshot.coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert!(!frame.snapshot.coverage.complete_scope);
        assert_eq!(reader.query_count(), 3);
    }
    let mut reader = reader(vec![Err(ReadError::Stopped(CollectionStop::Cancelled))], IdentityDetail::AzureDatabase);
    let error = crate::activity::census::capture(&mut reader, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(reader.query_count(), 1, "no actor read follows a terminal authority failure");
}

#[tokio::test]
async fn selected_database_reader_keeps_the_existing_native_template_and_fixed_scope_parameter() {
    let mut owner = reader(vec![Ok(vec![metadata(42)])], IdentityDetail::Endpoint);
    let baseline = owner.observe_baseline().await.unwrap();
    baseline.into_complete().unwrap();
    assert_eq!(owner.session().calls.len(), 1);
    assert_eq!(
        owner.session().calls[0].sql,
        sql::metadata(IdentityDetail::Endpoint, page_server_reads::Availability::Unknown)
    );
    assert!(
        matches!(&owner.session().calls[0].parameters[1], Parameter::Integer(value) if *value == CURRENT_DATABASE_SCOPE)
    );
    assert_eq!(CURRENT_DATABASE_SCOPE, 1);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}

#[test]
fn current_activity_frames_keep_current_dmv_filters_and_select_catalog_context_by_original_name() {
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        let native = sql::metadata(identity, page_server_reads::Availability::Unknown);
        assert_eq!(native.matches(culprit_mssql_knowledge::database_identity::catalog::BINDING).count(), 1);
        assert!(native.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name) AS compatibility_level"));
        assert!(native.contains("FROM (SELECT @culprit_catalog_current_name AS database_name) d"));
        assert!(native.contains("r.database_id=DB_ID()"));
        assert!(!native.contains("FROM sys.databases WHERE database_id=DB_ID()"));
        assert_eq!(native.contains("g.database_id=DB_ID()"), identity == IdentityDetail::AzureDatabase);
    }
}

mod profile;
