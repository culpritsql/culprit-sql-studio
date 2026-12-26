use super::*;
use crate::instance::test_support::{epoch, metadata_of};
use crate::read::{ReadError, ReadResult};
use crate::read::{ReadSession, SqlServerSession};
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::Counter;
use culprit_model::error::{ExpectedValue, FoundValue, ReadStep, RefusedAnswer};
use culprit_model::{ErrorCode, SourceState};
use culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row;
use culprit_mssql_knowledge::replication::reads::fixture::{availability, geo, layout, primary, unavailable};
use culprit_mssql_knowledge::replication::samples::{MSSQL_AZURE_REPLICA_STATE_SOURCE, OwnedSample};
use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
use culprit_protocol::{CollectionStop, SourcePartition, SourceShutdown};
use culprit_read::NativeFrozenCapture;

const BEFORE: &str = "2020-01-01T06:01:58Z";
const AFTER: &str = "2020-01-01T06:02:01Z";
const FINAL: &str = "2020-01-01T06:02:02Z";

fn reader_budget() -> CollectionBudget {
    CollectionBudget { page_rows: 2, ..Default::default() }
}

fn native_reader(io: FakeRead, budget: &CollectionBudget) -> Reader<FakeRead> {
    Reader::bind(io, declaration(budget.clone(), "fixture.invalid", 1433).unwrap())
}

fn authority(edition: i64, at: &str) -> Vec<ReadResult<Vec<Rec>>> {
    let platform = replace(&metadata_of(edition), &[("observed_at", Val::Text(at.into()))]);
    let database = replace(&row(edition), &[("observed_at", Val::Text(at.into()))]);
    let mut replies = vec![Ok(vec![platform])];
    if edition != 5 {
        replies.push(Ok(vec![epoch(100)]));
    }
    replies.push(Ok(vec![database]));
    replies
}

fn pressure() -> Rec {
    replace(
        &latest_row("2020-01-01T06:01:59Z"),
        &[
            ("avg_cpu_percent", Val::Float(10.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    )
}

// Azure rechecks reuse their original native identity projection; boxed/MI rechecks re-observe native platform
// and instance epoch on the same held connection. These helpers declare replies, never production policy.
fn recheck(edition: i64, at: &str) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = authority(edition, at);
    if edition == 5 {
        let _ = replies.remove(0);
    }
    replies
}

/// What a server or a managed instance answers about its availability groups.
pub(in crate::telemetry) fn replies(edition: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut data = vec![
        Ok(vec![layout(if edition == 8 { Val::Null } else { Val::Int(1) }, 1)]),
        Ok(vec![primary(), availability()]),
    ];
    if edition == 8 {
        data.push(Ok(vec![geo()]));
    }
    completed(edition, data)
}

/// A server from before the columns that only newer versions have.
pub(in crate::telemetry) fn older_replies() -> Vec<ReadResult<Vec<Rec>>> {
    let row = layout(Val::Int(1), 0);
    let missing = row.columns().filter(|(name, _)| name.ends_with("_column")).map(|(name, _)| (name, Val::Int(0)));
    completed(3, vec![Ok(vec![replace(&row, &missing.collect::<Vec<_>>())]), Ok(vec![primary(), availability()])])
}

/// A server whose load is looked at first, because its read is approved.
pub(in crate::telemetry) async fn approved() -> FakeRead {
    let mut server = FakeRead::new(authority(3, BEFORE)).with_generation(1);
    let owner = culprit_mssql_knowledge::local_source::Context::read(&mut server, "fixture.invalid", 1433).await;
    let context = owner.as_ref().unwrap().completed(owner.as_ref().unwrap()).unwrap();
    let (target, partition) = (context.target, context.partition);
    let approval = crate::telemetry::scripted_profile::builtin(target, partition, context.database_writable, || true);
    let mut replies = replies(3);
    replies.insert(3, Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()]));
    FakeRead::new(replies).with_generation(1).with_binding(approval.guard().clone())
}

/// An Azure SQL database with its geo links, its own state and its topology.
pub(in crate::telemetry) fn azure_replies() -> Vec<ReadResult<Vec<Rec>>> {
    use culprit_mssql_knowledge::replication::reads::authority::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::azure_state::fixture::row as local;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![metadata("2020-01-01T06:01:59Z", true)]));
    replies.push(Ok(vec![topology(1)]));
    replies.push(Ok(vec![local()]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![metadata("2020-01-01T06:02:03Z", true)]));
    replies
}

fn completed(edition: i64, data: Vec<ReadResult<Vec<Rec>>>) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = authority(edition, BEFORE);
    if edition == 5 {
        replies.push(Ok(vec![pressure()]));
    }
    replies.extend(data);
    if edition == 5 {
        replies.push(Ok(vec![culprit_mssql_knowledge::replication::reads::selection::fixture::metadata(
            "General Purpose",
            AFTER,
        )]));
    }
    replies.extend(recheck(edition, AFTER));
    replies.extend(recheck(edition, FINAL));
    replies
}

fn reader(edition: i64, data: Vec<ReadResult<Vec<Rec>>>) -> Reader<FakeRead> {
    native_reader(FakeRead::new(completed(edition, data)), &reader_budget())
}

#[tokio::test]
async fn boxed_and_managed_instance_snapshots_export_the_same_native_ag_reader_with_exact_scope_and_receipts() {
    for edition in [3, 8] {
        let mut reader = native_reader(FakeRead::new(replies(edition)), &reader_budget());
        assert_eq!(reader.query_count(), 0, "constructor does no native work");
        let frame = reader.observe().await.unwrap();
        assert!(frame.context.partition.is_qualified());
        assert!(matches!(frame.context.partition, SourcePartition::InstanceLocal { .. }));
        assert_eq!(frame.rows.len(), if edition == 8 { 3 } else { 2 });
        assert_eq!(frame.sources.len(), if edition == 8 { 2 } else { 1 });
        assert!(frame.sources.iter().all(|coverage| coverage.complete_scope));
        let OwnedSample::Availability(native) = &frame.rows[1].fact else { panic!() };
        assert_eq!(native.progress.log_send_queue_kb, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(native.is_local, Some(false));
        assert_eq!(native.progress.is_primary, Some(false));
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), if edition == 8 { 12 } else { 11 });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn azure_geo_uses_its_original_member_and_pressure_guard_without_ag_sql_or_primary_role_fabrication() {
    let secondary =
        replace(&geo(), &[("role", Val::Int(1)), ("lag_seconds", Val::Null), ("last_replication_at", Val::Null)]);
    let mut reader = reader(5, vec![Ok(vec![secondary])]);
    let frame = reader.observe().await.unwrap();
    assert!(frame.context.partition.is_qualified());
    assert_eq!(frame.rows[0].source, crate::replication::Selection::GeoLinks.source());
    let OwnedSample::Geo(link) = &frame.rows[0].fact else { panic!() };
    assert_eq!(link.role, Some(1));
    assert!(link.lag_seconds.is_none() && link.last_replication_at.is_none());
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 7);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn independent_mi_permission_failures_preserve_readable_facts_and_the_original_unavailable_outcome() {
    let denied = Ok(vec![unavailable(229)]);
    let mut reader = reader(8, vec![Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()]), denied]);
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    assert_eq!(frame.sources[0].state, SourceState::Collected);
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert_eq!(frame.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!frame.sources[1].complete_scope);
    assert!(reader.verify().await.unwrap());
}

#[tokio::test]
async fn empty_and_denied_sources_remain_distinct_even_with_zero_visible_links() {
    for failed in [false, true] {
        let reply = if failed { Ok(vec![unavailable(229)]) } else { Ok(vec![]) };
        let mut reader = reader(5, vec![reply]);
        let frame = reader.observe().await.unwrap();
        assert!(frame.rows.is_empty());
        assert_eq!(frame.sources[0].state, if failed { SourceState::Unavailable } else { SourceState::Empty });
        assert_eq!(frame.sources[0].complete_scope, !failed);
        assert!(reader.verify().await.unwrap());
    }
}

#[tokio::test]
async fn changed_native_generations_or_roles_refuse_the_frame_without_a_fresh_family_read() {
    for field in ["database_file_guid", "recovery_fork_guid", "updateability"] {
        let mut replies = authority(3, BEFORE);
        replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
        let mut after = recheck(3, AFTER);
        let changed = replace(
            &row(3),
            &[
                ("observed_at", Val::Text(AFTER.into())),
                (
                    field,
                    Val::Text(if field == "updateability" { "READ_ONLY" } else { "another-native-generation" }.into()),
                ),
            ],
        );
        *after.last_mut().unwrap() = Ok(vec![changed]);
        replies.extend(after);
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(reader.session().calls.len(), 8);
        assert_eq!(
            reader
                .session()
                .calls
                .iter()
                .filter(|call| call.sql.contains("FROM sys.dm_hadr_database_replica_states drs"))
                .count(),
            1
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn final_member_epoch_change_cannot_complete_the_source_and_unconfirmed_close_stays_explicit() {
    let mut replies = authority(3, BEFORE);
    replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    replies.extend(recheck(3, AFTER));
    let mut final_context = recheck(3, FINAL);
    final_context[1] = Ok(vec![epoch(101)]);
    replies.extend(final_context);
    let mut io = FakeRead::new(replies);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut reader = native_reader(io, &reader_budget());
    reader.observe().await.unwrap();
    assert!(!reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn caller_query_budget_stops_replication_without_post_read_native_work() {
    for allowed in [0, 3, 4] {
        let mut replies = authority(3, BEFORE);
        replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary()])]);
        let mut reader = native_reader(FakeRead::new(replies).with_query_limit(allowed), &reader_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
        assert_eq!(reader.session().calls.len() as u32, allowed);
        assert!(reader.verify().await.is_err());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cancelled_native_reads_never_publish_a_partial_frame_or_start_a_second_family() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut replies = authority(8, BEFORE);
        replies.extend([Ok(vec![layout(Val::Null, 1)]), Err(ReadError::Stopped(stop)), Ok(vec![geo()])]);
        let mut io = FakeRead::new(replies);
        io.shutdown = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        let shutdown = io.shutdown;
        let mut reader = native_reader(io, &reader_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(reader.session().calls.len(), 5);
        assert!(reader.verify().await.is_err());
        assert!(!reader.session().calls.iter().any(|call| call.sql.contains("sys.dm_geo_replication_link_status")));
        assert_eq!(reader.close().await, shutdown);
        assert_eq!(reader.session().closed, 1);
    }
}

#[tokio::test]
async fn missing_native_owner_information_retains_positive_rows_only_with_partial_qualification() {
    let mut replies = authority(3, BEFORE);
    replies[1] = Err(refusal(ErrorCode::PermissionDenied, 300));
    replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    let mut after = recheck(3, AFTER);
    after[1] = Err(refusal(ErrorCode::PermissionDenied, 300));
    replies.extend(after);
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    assert!(!frame.context.partition.is_qualified());
    assert_eq!(frame.sources[0].state, SourceState::Partial);
    assert_eq!(frame.sources[0].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!frame.sources[0].complete_scope);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn selected_hyperscale_topology_reuses_original_header_and_final_witness_within_declared_total_budget() {
    use culprit_mssql_knowledge::replication::reads::selection::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![metadata("Hyperscale", "2020-01-01T06:01:59Z")]));
    replies.push(Ok(vec![topology(1)]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![metadata("Hyperscale", "2020-01-01T06:02:03Z")]));
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    assert_eq!(reader.query_count(), 0);
    let frame = reader.observe().await.unwrap();
    let scope = frame.scope.as_ref().expect("Hyperscale scope");
    assert_eq!(scope.database_id, 7);
    assert_eq!(frame.context.database_writable, Some(true));
    assert_eq!(frame.rows.len(), 2);
    let point = frame
        .rows
        .iter()
        .find_map(|row| match &row.fact {
            OwnedSample::Hyperscale(point) => Some(point),
            _ => None,
        })
        .unwrap();
    assert_eq!(point.parent_replica_id.as_deref(), Some(scope.replica_id.as_str()));
    assert_eq!(frame.sources[1].state, SourceState::Partial);
    assert!(!frame.sources[1].complete_scope);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 9);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let bounded = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(bounded.max_queries, 14);
    assert_eq!(crate::read::ReadSession::budget_after_setup(bounded).unwrap().max_queries, 13);
}

#[tokio::test]
async fn topology_final_role_or_scope_drift_refuses_completion_without_new_read_or_healing() {
    use culprit_mssql_knowledge::replication::reads::selection::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    for changed in ["observer_replica_id", "selected_database_id", "updateability", "observed_at"] {
        let mut replies = authority(5, BEFORE);
        replies.push(Ok(vec![pressure()]));
        replies.push(Ok(vec![]));
        replies.push(Ok(vec![metadata("Hyperscale", "2020-01-01T06:01:59Z")]));
        replies.push(Ok(vec![topology(1)]));
        replies.extend(recheck(5, AFTER));
        replies.extend(recheck(5, FINAL));
        let value = match changed {
            "selected_database_id" => Val::Int(8),
            "updateability" => Val::Text("READ_ONLY".into()),
            "observed_at" => Val::Text(BEFORE.into()),
            _ => Val::Text("11111111-1111-1111-1111-111111111111".into()),
        };
        replies.push(Ok(vec![replace(&metadata("Hyperscale", "2020-01-01T06:02:03Z"), &[(changed, value)])]));
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        reader.observe().await.unwrap();
        assert!(reader.verify().await.is_err(), "{changed}");
        assert_eq!(reader.query_count(), 9);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn selected_topology_intersects_stricter_total_query_caps_and_keeps_final_native_proof_mandatory() {
    use culprit_mssql_knowledge::replication::reads::selection::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    for total in [9, 10] {
        let mut replies = authority(5, BEFORE);
        replies.push(Ok(vec![pressure()]));
        replies.push(Ok(vec![geo()]));
        replies.push(Ok(vec![metadata("Hyperscale", "2020-01-01T06:01:59Z")]));
        replies.push(Ok(vec![topology(1)]));
        replies.extend(recheck(5, AFTER));
        replies.extend(recheck(5, FINAL));
        replies.push(Ok(vec![metadata("Hyperscale", "2020-01-01T06:02:03Z")]));
        let mut budget = reader_budget();
        budget.max_queries = total;
        budget = bounded_budget(&budget);
        let after_setup = ReadSession::budget_after_setup(budget.clone()).unwrap();
        assert_eq!(after_setup.max_queries, total - 1);
        let io = FakeRead::new(replies).with_query_limit(after_setup.max_queries);
        let mut reader = native_reader(io, &budget);
        reader.observe().await.unwrap();
        if total == 9 {
            assert_eq!(CollectionStop::from_error(&reader.verify().await.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(reader.query_count(), 8);
        } else {
            assert!(reader.verify().await.unwrap());
            assert_eq!(reader.query_count(), 9);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn azure_local_state_and_topology_share_one_original_schema_final_witness_and_strict_total_budget() {
    for total in [10, 11] {
        let mut budget = reader_budget();
        budget.max_queries = total;
        budget = bounded_budget(&budget);
        let after_setup = ReadSession::budget_after_setup(budget.clone()).unwrap();
        let mut reader =
            native_reader(FakeRead::new(azure_replies()).with_query_limit(after_setup.max_queries), &budget);
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.rows.len(), 3);
        assert_eq!(frame.sources.len(), 3);
        let state = frame
            .rows
            .iter()
            .find_map(|row| match &row.fact {
                OwnedSample::AzureLocal(point) => Some(point),
                _ => None,
            })
            .unwrap();
        assert!(state.group_id.is_none() && state.group_database_id.is_none());
        assert_eq!(state.database_id, 7);
        assert!(state.is_local);
        if total == 10 {
            assert_eq!(CollectionStop::from_error(&reader.verify().await.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(reader.query_count(), 9);
        } else {
            assert!(reader.verify().await.unwrap());
            assert_eq!(reader.query_count(), 10);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn completed_local_state_permission_failure_preserves_other_replication_families_and_original_final_authority() {
    use culprit_mssql_knowledge::replication::reads::authority::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![metadata("2020-01-01T06:01:59Z", true)]));
    replies.push(Ok(vec![topology(1)]));
    replies.push(Ok(vec![unavailable(229)]));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![metadata("2020-01-01T06:02:03Z", true)]));
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.rows.len(), 2);
    let coverage = &frame.sources[2];
    assert_eq!(coverage.source, MSSQL_AZURE_REPLICA_STATE_SOURCE);
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 10);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_later_local_state_clock_cannot_regress_behind_the_preceding_topology_or_trigger_final_repair_reads() {
    use culprit_mssql_knowledge::replication::reads::authority::fixture::metadata;
    use culprit_mssql_knowledge::replication::reads::azure_state::fixture::row as local;
    use culprit_mssql_knowledge::replication::reads::selection::fixture::topology;
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![metadata("2020-01-01T06:01:59Z", true)]));
    replies.push(Ok(vec![topology(1)]));
    replies.push(Ok(vec![replace(&local(), &[("observed_at", Val::Text("2020-01-01T06:01:59.5Z".into()))])]));
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(reader.session().queries(), 7);
    assert!(reader.verify().await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn failed_replication_retry_cannot_verify_the_previous_frames_owner() {
    let mut replies = authority(3, BEFORE);
    replies.extend([Ok(vec![layout(Val::Int(1), 1)]), Ok(vec![primary(), availability()])]);
    replies.extend(recheck(3, AFTER));
    replies.extend(recheck(3, FINAL));
    replies.push(Err(ReadError::Stopped(CollectionStop::TimedOut)));
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    assert!(reader.observe().await.is_err());
    let count = reader.query_count();
    assert!(reader.verify().await.is_err());
    assert_eq!(reader.query_count(), count);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// An Azure SQL database outside Hyperscale: it has its geo links and its own state, and no topology to ask for.
fn local_state_replies(state: Vec<Rec>) -> Vec<ReadResult<Vec<Rec>>> {
    use culprit_mssql_knowledge::replication::reads::authority::fixture::metadata;
    let layout = |at| replace(&metadata(at, true), &[("database_edition", Val::Text("General Purpose".into()))]);
    let mut replies = authority(5, BEFORE);
    replies.push(Ok(vec![pressure()]));
    replies.push(Ok(vec![geo()]));
    replies.push(Ok(vec![layout("2020-01-01T06:01:59Z")]));
    replies.push(Ok(state));
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(Ok(vec![layout("2020-01-01T06:02:03Z")]));
    replies
}

fn local_state() -> Rec {
    culprit_mssql_knowledge::replication::reads::azure_state::fixture::row()
}

/// The same answers from another replica, as after a switch.
fn from_replica(replies: Vec<ReadResult<Vec<Rec>>>, id: &str) -> Vec<ReadResult<Vec<Rec>>> {
    let own = |row: Rec| {
        let known = row.str("replica_id").is_some();
        let row = replace(&row, &[("observer_replica_id", Val::Text(id.into()))]);
        if known { replace(&row, &[("replica_id", Val::Text(id.into()))]) } else { row }
    };
    replies.into_iter().map(|reply| reply.map(|rows| rows.into_iter().map(own).collect())).collect()
}

const OTHER_REPLICA: &str = "55555555-5555-5555-5555-555555555555";

#[tokio::test]
async fn one_negative_optional_number_costs_only_itself_in_the_local_state() {
    let state = replace(&local_state(), &[("low_water_mark_for_ghosts", Val::Int(-1))]);
    let mut reader = native_reader(FakeRead::new(local_state_replies(vec![state])), &reader_budget());
    let frame = reader.observe().await.unwrap_or_else(|error| {
        panic!("{:?} after {} statements", CollectionStop::from_error(&error), reader.query_count())
    });
    assert_eq!(frame.rows.len(), 2);
    let OwnedSample::AzureLocal(point) = &frame.rows[1].fact else { panic!() };
    assert_eq!(point.progress.low_water_mark_for_ghosts, None);
    let unread = &frame.sources[2].unread_counts;
    assert_eq!((unread[0].column.as_str(), unread[0].rows, unread.len()), ("low_water_mark_for_ghosts", 1, 1));
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 9);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// Only the owner before the reads and after them decides whether a frame may be published. A replica that was never
/// seen before, or that hasn't filled in its progress yet, is an ordinary owner.
#[tokio::test]
async fn a_new_observer_right_after_a_switch_is_read_like_any_other() {
    let nulls = local_state();
    let kept = ["database_id", "replica_id", "is_local", "state_present"];
    let frame = ["selected_database_id", "observer_replica_id", "updateability", "observed_at"];
    let null =
        |name: &str, value: &Val| if kept.contains(&name) || frame.contains(&name) { value.clone() } else { Val::Null };
    let nulls = Rec::new(nulls.columns().map(|(name, value)| (name, null(name, value))));
    for state in [local_state(), nulls] {
        let replies = from_replica(local_state_replies(vec![state]), OTHER_REPLICA);
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.scope.as_ref().unwrap().replica_id, OTHER_REPLICA);
        assert_eq!((frame.rows.len(), frame.sources[2].records), (2, 1));
        assert_eq!(frame.sources[2].state, SourceState::Partial, "one replica never proves that there is no other");
        assert!(frame.sources[2].refused.is_none());
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 9);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// The view has no row about the replica that answers. That isn't an empty answer, and nothing in it was malformed.
#[tokio::test]
async fn a_missing_local_row_is_unavailable_and_leaves_the_geo_links() {
    let state = local_state();
    let frame = ["selected_database_id", "observer_replica_id", "updateability", "observed_at"];
    let missing = Rec::new(state.columns().map(|(name, value)| match name {
        "state_present" => (name, Val::Int(0)),
        _ if frame.contains(&name) => (name, value.clone()),
        _ => (name, Val::Null),
    }));
    let mut replies = from_replica(local_state_replies(vec![missing]), OTHER_REPLICA);
    replies.pop();
    let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
    let frame = reader.observe().await.unwrap();
    assert!(matches!(frame.rows.as_slice(), [row] if matches!(row.fact, OwnedSample::Geo(_))));
    let local = &frame.sources[2];
    assert_eq!((local.state, local.error_code), (SourceState::Unavailable, Some(ErrorCode::NotFound)));
    assert_eq!((&local.refused, local.stopped), (&None, None));
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 8);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_unusable_local_state_leaves_the_geo_links_and_the_final_check_of_their_owner() {
    let missing = replace(&local_state(), &[("is_local", Val::Null)]);
    let mistyped = replace(&local_state(), &[("database_id", Val::Text("canary".into()))]);
    let column = RefusedAnswer::column;
    for (state, answer) in [
        (vec![local_state(), local_state()], RefusedAnswer::Rows { expected: 1, found: 2 }),
        (vec![missing], column("is_local", ExpectedValue::Flag, FoundValue::Null)),
        (vec![mistyped], column("database_id", ExpectedValue::WholeNumber, FoundValue::OtherType)),
    ] {
        let mut replies = local_state_replies(state);
        // Nothing depends on the layout anymore, so nobody asks for it again.
        replies.pop();
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        let frame = reader.observe().await.unwrap();
        assert!(matches!(frame.rows.as_slice(), [row] if matches!(row.fact, OwnedSample::Geo(_))));
        assert_eq!(frame.sources[0].state, SourceState::Collected);
        assert_eq!(frame.sources[1].state, SourceState::NotApplicable);
        assert_eq!(frame.sources[2].state, SourceState::Unavailable);
        assert_eq!(frame.sources[2].refused, Some(answer));
        assert!(!serde_json::to_string(&frame.sources).unwrap().contains("canary"));
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 8);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

/// A switch while the read runs. Neither owner's state may be published, and the reason is the switch even if the
/// local row is unusable as well.
#[tokio::test]
async fn a_switch_between_the_first_and_the_last_check_publishes_nothing_and_the_next_read_recovers() {
    let unusable = vec![local_state(), local_state()];
    for state in [vec![local_state()], unusable] {
        let mut replies = local_state_replies(state);
        let after = from_replica(vec![replies.remove(6)], OTHER_REPLICA);
        replies.truncate(6);
        replies.extend(after);
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(error.refused_answer().is_none());
        let read = reader.stopped_read().unwrap();
        assert_eq!((read.step, read.statement), (Some(ReadStep::Recheck), None));
        assert_eq!(reader.query_count(), 7);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let changed_at_the_end = {
        let mut replies = local_state_replies(vec![local_state()]);
        let end = from_replica(replies.split_off(7), OTHER_REPLICA);
        replies.extend(end);
        replies
    };
    let mut reader = native_reader(FakeRead::new(changed_at_the_end), &reader_budget());
    reader.observe().await.unwrap();
    assert!(!reader.verify().await.unwrap(), "the frame of the first owner can't be confirmed anymore");
    let next = from_replica(local_state_replies(vec![local_state()]), OTHER_REPLICA);
    let mut reader = native_reader(FakeRead::new(next), &reader_budget());
    assert_eq!(reader.observe().await.unwrap().rows.len(), 2);
    assert!(reader.verify().await.unwrap());
}

/// An unusable answer about the owner itself still ends the read, and then its account names the statement.
#[tokio::test]
async fn a_read_that_ends_at_an_unusable_answer_says_in_which_part_and_statement() {
    for (reply, step, column) in
        [(1, ReadStep::Describe, "selected_database_id"), (6, ReadStep::Recheck, "selected_database_id")]
    {
        let mut replies = local_state_replies(vec![local_state()]);
        let Ok(rows) = &mut replies[reply] else { panic!() };
        rows[0] = replace(&rows[0], &[(column, Val::Text("canary".into()))]);
        let mut reader = native_reader(FakeRead::new(replies), &reader_budget());
        let error = reader.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        let expected = RefusedAnswer::column(column, ExpectedValue::WholeNumber, FoundValue::OtherType);
        assert_eq!(error.refused_answer(), Some(&expected));
        assert_eq!(reader.stopped_read().unwrap().step, Some(step));
        assert_eq!(reader.query_count() as usize, reply + 1);
    }
}
