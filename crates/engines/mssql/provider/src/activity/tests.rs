use super::*;
use crate::resources::test_support::refusal;
use crate::{read::ReadResult, value::Val};
use culprit_model::{coverage::UnfitRow, wait_resources::WaitResourceKind};
use culprit_mssql_knowledge::activity::live::LiveParticipant;
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
pub(crate) use culprit_mssql_knowledge::activity::reads::held::fixture::metadata;
use culprit_mssql_knowledge::activity::reads::held::fixture::{
    Call, FakeRead, baseline_reader, gone, healthy, idle, reader, replace, running, without_statement,
};
use culprit_mssql_knowledge::activity::reads::page_server_reads::Availability;
use culprit_mssql_knowledge::statement_texts::query;
use culprit_protocol::activity::{ActivityPopulation, AnswerPart, CodeContent, MissingPart, MissingReason};
mod census;

impl NativeRead for FakeRead {}
fn xml_parameter(call: &Call) -> &str {
    match &call.parameters[0] {
        Parameter::Text(value) => value,
        _ => panic!("expected typed selectors"),
    }
}

#[tokio::test]
async fn live_and_baseline_share_all_request_facts_without_baseline_sql_enrichment() {
    let sql = "SELECT N'private-activity-canary' FROM dbo.orders";
    let rows = vec![metadata(42), running(&healthy(99), "CD12")];
    let mut interactive =
        reader(vec![Ok(rows.clone()), Ok(vec![details(1, "SELECT 1"), details(0, sql)])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    let session = live.census.rows.iter().find(|row| row.point.key.session.id == "42").unwrap();
    assert_eq!(live.census.rows.len(), 2);
    assert_eq!(session.sql.as_deref(), Ok(sql));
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
    assert_eq!(exporting.query_count(), 4);
    assert!(exporting.session().calls[3].sql.contains("FROM sys.databases WHERE name=@culprit_catalog_current_name"));
    assert!(exporting.session().calls[3].sql.contains("@culprit_catalog_current_id int=DB_ID()"));
    assert!(!exporting.session().calls.iter().any(|call| call.sql.contains("sys.dm_exec_sql_text")));
    assert!(xml_parameter(&interactive.session().calls[2]).contains("ordinal=\"1\" handle=\"CD12\""));
}
#[tokio::test]
async fn idle_previous_batches_are_separate_from_the_metadata_baseline() {
    let last = "UPDATE dbo.orders SET status=N'previous-batch-canary'";
    let rows = vec![metadata(42), idle(55)];
    let mut interactive =
        reader(vec![Ok(rows.clone()), Ok(vec![details(1, "SELECT 1"), details(0, last)])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    let sleeper = live.census.rows.iter().find(|row| row.point.key.session.id == "55").unwrap();
    assert_eq!(sleeper.sql.as_deref(), Ok(last));
    assert!(sleeper.point.idle && sleeper.point.key.request.is_none());
    assert_eq!(sleeper.point.elapsed_ms, None, "a prior batch has no current-request elapsed time");
    assert_eq!(sleeper.point.transaction_age_ms, Some(culprit_model::Counter::new(90_000)));
    assert_eq!(sleeper.point.session_counters.cpu_ms, Some(culprit_model::Counter::new(1000)));
    assert_eq!(interactive.query_count(), 3, "one read brings the running statements and the last batches");
    assert_eq!(interactive.session().calls[2].sql, query());
    let began = "session=\"55\" login=\"2020-01-01T07:00:00.1533333\" began=\"2020-01-01T07:55:00.0000000\"";
    assert!(xml_parameter(&interactive.session().calls[2]).contains(began));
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
    assert_eq!(exporting.query_count(), 4);
}
#[tokio::test]
async fn sql_handles_and_offsets_allow_statements_without_query_hashes() {
    for hash in [Val::Null, Val::Text("0000000000000000".into())] {
        let metadata = replace(&metadata(42), &[("query_hash", hash), ("command", Val::Text("WAITFOR".into()))]);
        let mut reader = reader(
            vec![Ok(vec![metadata]), Ok(vec![details(0, "WAITFOR DELAY '00:00:10'")])],
            IdentityDetail::Endpoint,
        );
        let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
        assert_eq!(live.census.rows[0].sql.as_deref(), Ok("WAITFOR DELAY '00:00:10'"));
        let selectors = xml_parameter(&reader.session().calls[2]);
        assert!(selectors.contains("handle=\"ABAB"));
        assert!(selectors.contains("begin=\"0\" end=\"-1\""));
    }
}
#[tokio::test]
async fn null_request_counters_never_fall_back_to_session_lifetime_totals() {
    let input = replace(&metadata(42), &[("request_cpu_ms", Val::Null), ("request_logical_reads", Val::Int(0))]);
    let mut reader = reader(vec![Ok(vec![input]), Ok(vec![details(0, "SELECT 1")])], IdentityDetail::Endpoint);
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
    let mut reader = culprit_mssql_knowledge::activity::reads::held::fixture::reader(
        vec![Ok(vec![metadata(42), metadata(43)])],
        IdentityDetail::Endpoint,
    );
    reader.fixture_options_mut().budget.max_snapshot_rows = 1;
    let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(reader.session().calls[1].limit, 2);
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
    assert_eq!(live.census.rows[0].sql, Err(PayloadUnavailable::Restricted));
    let reason = MissingReason::Refused { code: ErrorCode::PermissionDenied };
    assert_eq!(live.missing, [MissingPart { part: AnswerPart::Statements, reason }]);
    assert_eq!(reader.session().closed, 1);
}
/// The SQL is the last question of this reading, so a stop at its time limit costs only the SQL once SQL Server has
/// confirmed it. After every other stop nobody knows what the session still does. An answer over its bytes was cut off in
/// the middle, for example, and its rest is still on the way.
#[tokio::test]
async fn stopped_or_unconfirmed_reads_close_owned_work_and_never_return_fresh_live_counts() {
    for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed, CollectionStop::ByteLimit] {
        let mut reader = reader(vec![Ok(vec![metadata(42)]), Err(ReadError::Stopped(stop))], IdentityDetail::Endpoint);
        let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!((reader.query_count(), reader.session().closed), (3, 1), "nothing follows {stop:?}");
    }
    let mut reader =
        reader(vec![Ok(vec![replace(&metadata(42), &[("session_id", Val::Null)])])], IdentityDetail::Endpoint);
    reader.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
    let error = crate::live::collect_native_from(&mut reader, false).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
}
/// A live reading has the same list as a poll. One row too many costs neither of them the others, and both say so.
#[tokio::test]
async fn a_session_that_is_listed_twice_is_in_a_live_reading_once() {
    let (began, later) = ("2020-01-01T07:00:00.1533333", "2020-01-01T07:00:00.2533333");
    let at = |column, time: &str| [(column, Val::Text(time.into()))];
    let ended = replace(&metadata(42), &at("request_generation", "2020-01-01T07:00:00.2000000"));
    let has_its_number = replace(&metadata(42), &at("session_generation", later));
    for (rows, login, why) in [
        (vec![metadata(42), metadata(42)], began, UnfitRow::ListedTwice),
        (vec![ended, has_its_number], later, UnfitRow::EndedSession),
    ] {
        let mut reader = reader(vec![Ok(rows), Ok(vec![details(0, "SELECT 1")])], IdentityDetail::Endpoint);
        let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
        let logins = live.census.rows.iter().map(|row| row.point.key.session.generation.as_str()).collect::<Vec<_>>();
        assert_eq!(logins, [login], "{why:?}");
        let coverage = &live.census.snapshot.coverage;
        assert_eq!(coverage.unfit_rows.iter().map(|rows| rows.why).collect::<Vec<_>>(), [why]);
        assert!(!coverage.complete_scope, "{why:?}");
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
            ("incarnation", Val::Null),
            ("physical_incarnation", Val::Null),
        ],
    );
    let mut reader = reader(vec![Ok(vec![row]), Ok(vec![details(0, "SELECT 1")])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    assert_eq!(reader.session().calls[1].sql, sql::chosen_sessions(IdentityDetail::Endpoint, Availability::Unknown));
    assert_eq!(reader.query_count(), 3);
}

/// While SQL Server compiles a batch for the first time, it names the batch and no statement of it. A live reading keeps
/// that batch, so its one read of SQL text covers these requests too. A poll reads no text.
#[tokio::test]
async fn requests_without_a_statement_get_their_batch_from_one_live_read_and_none_in_a_poll() {
    let batch = "SELECT id FROM app.orders; DELETE FROM app.orders";
    let compiling = |id| replace(&without_statement(&metadata(id)), &[("sql_handle", Val::Text("0200AB".into()))]);
    let rows = vec![compiling(42), compiling(43)];
    let mut interactive = reader(vec![Ok(rows.clone()), Ok(vec![details(0, batch)])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 2);
    for LiveParticipant { point, sql } in &live.census.rows {
        assert_eq!(point.request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        let CodeContent::Batch { text: DefinitionPayload::Available { text, .. } } =
            &point.code.as_ref().unwrap().content
        else {
            panic!()
        };
        assert_eq!((sql.is_err(), text.as_str()), (true, batch));
    }
    assert_eq!(interactive.query_count(), 3);
    let read = &interactive.session().calls[2];
    assert_eq!((&read.sql, read.limit), (&query(), 1), "both run the same batch");
    let most = CollectionBudget::default().max_sql_bytes;
    assert!(xml_parameter(read).contains(&format!("largest=\"{most}\"")));
    let mut exporting = baseline_reader(rows);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let not_read = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    for row in &frame.rows {
        assert_eq!(row.request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
        assert_eq!(row.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
        assert_eq!(row.code.as_ref().unwrap().content, CodeContent::Batch { text: not_read.clone() });
    }
    assert_eq!(exporting.query_count(), 4);
    assert!(!exporting.session().calls.iter().any(|call| call.sql.contains("sys.dm_exec_sql_text")));
}

#[tokio::test]
async fn native_requests_without_a_statement_position_preserve_counters_without_fetching_sql() {
    let metadata = replace(
        &metadata(42),
        &[("statement_start", Val::Null), ("statement_end", Val::Int(-1)), ("command", Val::Text("EXECUTE".into()))],
    );
    let mut interactive = reader(vec![Ok(vec![metadata.clone()])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    let LiveParticipant { point, sql } = &live.census.rows[0];
    assert_eq!(point.request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
    assert_eq!((sql, &point.code), (&Err(PayloadUnavailable::Missing), &None));
    assert_eq!(interactive.query_count(), 2);
    let mut exporting = baseline_reader(vec![metadata]);
    let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.rows[0].request_counters.as_ref().unwrap().cpu_ms, Some(culprit_model::Counter::new(10)));
    assert_eq!(frame.rows[0].statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
    assert_eq!(exporting.query_count(), 4);
}

#[tokio::test]
async fn an_observed_request_wins_over_a_later_absence_probe_without_attributing_ended_sql() {
    let metadata = replace(&metadata(42), &[("no_current_request", Val::Int(1))]);
    let ended = gone(0);
    let mut interactive = reader(vec![Ok(vec![metadata.clone()]), Ok(vec![ended.clone()])], IdentityDetail::Endpoint);
    let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
    assert_eq!(live.census.rows.len(), 1);
    assert_eq!(
        live.census.rows[0].point.request_counters.as_ref().unwrap().cpu_ms,
        Some(culprit_model::Counter::new(10))
    );
    assert_eq!(live.census.rows[0].point.command.as_deref(), Some("SELECT"));
    assert!(live.census.rows[0].sql.is_err());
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
        let mut interactive = reader(vec![Ok(vec![row.clone()]), Ok(vec![details(0, sql)])], IdentityDetail::Endpoint);
        let (live, _) = crate::live::collect_native_from(&mut interactive, false).await.unwrap();
        let participant = &live.census.rows[0];
        let wait_info = participant.point.wait.as_ref().unwrap();
        let targets = &wait_info.identified_resources;
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].kind, kind);
        assert_eq!(targets[0].native.id, "5:1:4144");
        assert_eq!(targets[0].native.qualifiers["source"], "sys.dm_exec_requests.wait_resource");
        assert!(wait_info.owners.iter().all(|owner| !owner.is_blocker()), "a waited-on page is not its holder");
        assert_eq!(participant.sql.as_deref(), Ok(sql));
        let mut exporting = baseline_reader(vec![row]);
        let frame = crate::activity::census::capture(&mut exporting, None).await.unwrap();
        let wait = frame.rows[0].wait.as_ref().unwrap();
        assert_eq!(&wait.identified_resources, targets);
        assert!(wait.owners.iter().all(|owner| !owner.is_blocker()));
        assert_eq!(interactive.query_count(), 3);
        assert_eq!(exporting.query_count(), 4);
    }
}

mod profile;
