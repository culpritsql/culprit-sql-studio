use super::*;
use crate::{
    native::activity::test_support::{consumers, row},
    read::test_support::Read,
    rows::Rec,
};
use culprit_mysql_knowledge::activity::MysqlActivityPoint;
#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::profile::measured;
use culprit_protocol::connection::ConnectionSpec;
#[cfg(test)]
use culprit_protocol::{CollectionReadFields, SourcePartition};
#[cfg(test)]
use culprit_read::FrozenStream;

pub(in crate::telemetry) fn specification() -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(culprit_mysql_knowledge::ID),
        host: "127.0.0.1".into(),
        port: Some(1),
        database: Some("shop".into()),
        user: Some("unused".into()),
        password: Some("unused".into()),
        ..Default::default()
    }
}
pub(in crate::telemetry) fn connector() -> Arc<Connector> {
    Arc::new(Connector::new(&specification()).unwrap())
}

pub(in crate::telemetry) fn context(at: &str, server: u64) -> Result<Vec<Rec>> {
    Ok(vec![Rec::from_values(vec![
        ("database_name", "shop".into()),
        ("names_case", 0u64.into()),
        ("server_id", server.into()),
        ("server_name", "fixture".into()),
        ("connection_id", 7u64.into()),
        ("version", "8.4.0".into()),
        ("login", "reader@%".into()),
        ("performance_schema", 1u64.into()),
        ("read_only", 0u64.into()),
        ("innodb_read_only", 0u64.into()),
        ("observed_at", at.into()),
    ])])
}
pub(in crate::telemetry) fn epoch() -> Result<Vec<Rec>> {
    Ok(vec![Rec::from_values(vec![
        ("native_member", "f54a461c-0001-4000-8000-000000000001".into()),
        ("observed_second", 10_000u64.into()),
        ("uptime", 100u64.into()),
    ])])
}
/// Where the answer to `SHOW GRANTS` stands. If only this one comes too late, the read goes on without it.
#[cfg(test)]
pub(in crate::telemetry) const GRANTS: usize = 2;
pub(in crate::telemetry) fn grants() -> Result<Vec<Rec>> {
    Ok(culprit_mysql_knowledge::grants::test_support::answer("SELECT, PROCESS"))
}
fn reader(after: Result<Vec<Rec>>) -> ActivityReader<Read> {
    ActivityReader {
        io: Read::with(vec![
            context("2020-01-01T06:00:00Z", 1),
            epoch(),
            grants(),
            Ok(consumers(true)),
            Ok(vec![row(1, "Query", true), row(2, "Sleep", false)]),
            after,
            epoch(),
        ])
        .with_native_phases()
        .with_query_budget(bounded_budget(&CollectionBudget::default()).max_queries, 7),
        connector: connector(),
        verified: None,
        budget: bounded_budget(&CollectionBudget::default()),
        generation: None,
        earlier_polls: Default::default(),
    }
}
#[cfg(test)]
#[tokio::test]
async fn a_quiet_poll_asks_nothing_optional_and_paging_asks_nothing_at_all() {
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    let frame = observe_frame(&mut reader).await;
    assert_eq!(reader.query_count(), 16, "includes PREPARE, EXECUTE and all seven native setup phases");
    assert!(frame.snapshot.coverage.complete_scope);
    assert_eq!(frame.snapshot.database_writable, Some(true));
    assert!(matches!(&frame.context.partition, SourcePartition::InstanceLocal { member:Some(member),epoch:Some(_) }
        if member.native.id == "f54a461c-0001-4000-8000-000000000001"));
    assert_eq!(frame.rows.len(), 2);
    // The host encodes native participants into the wire before paging them. The native phase ledger
    // remains unchanged while the common pager lends the decoded row identities.
    let keys = frame.rows.into_iter().map(|row| row.key).collect();
    let mut buffer = FrozenStream::new(keys);
    assert!(matches!(
        buffer.page(None, &reader.budget).unwrap(),
        CollectionReadFields::Page { records, next_cursor: None } if records.len() == 2
    ));
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 16, "verification uses frozen before/after evidence");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[cfg(test)]
#[tokio::test]
async fn source_or_terminal_identity_recheck_failure_withholds_observation_and_stops() {
    for after in [context("2020-01-01T06:00:00.200000Z", 2), Err(CollectionStop::Cancelled.error())] {
        let mut reader = reader(after);
        let error = reader.observe().await.err().unwrap();
        assert!(matches!(
            CollectionStop::from_error(&error),
            CollectionStop::SourceChanged | CollectionStop::Cancelled
        ));
        assert!(reader.verified.is_none());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn construction_has_no_native_work_and_close_keeps_it_empty() {
    let mut source = native_source(connector(), &bounded_budget(&CollectionBudget::default()), Default::default());
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 0);
}
#[cfg(test)]
#[test]
fn tighter_baseline_budget_remains_tighter_for_every_owned_constraint() {
    let budget = CollectionBudget {
        max_queries: 9,
        max_snapshot_rows: 2,
        page_rows: 1,
        statement_timeout_ms: 100,
        total_timeout_ms: 500,
        ..Default::default()
    };
    assert_eq!(bounded_budget(&budget), budget);
}

#[cfg(test)]
#[tokio::test]
async fn a_missing_native_member_retains_partial_activity_and_never_supplies_an_action_owner() {
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    for index in [1, 6] {
        reader.io.replies[index] =
            Ok(vec![epoch().unwrap().remove(0).with_fields(&[("native_member", crate::rows::Value::Null)])]);
    }
    let capture = observe_frame(&mut reader).await;
    assert_eq!(capture.rows.len(), 2);
    assert!(matches!(&capture.context.partition, SourcePartition::InstanceLocal { member: None, epoch: Some(_) }));
    let coverage = &capture.snapshot.coverage;
    assert_eq!(coverage.state, culprit_model::SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(reader.query_count(), 16);
    assert!(capture.context.is_valid());
}

#[cfg(test)]
#[tokio::test]
async fn a_changed_native_member_withholds_the_whole_original_frame() {
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    reader.io.replies[6] = Ok(vec![
        epoch().unwrap().remove(0).with_fields(&[("native_member", "f54a461c-0001-4000-8000-000000000002".into())]),
    ]);
    let error = reader.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(reader.verified.is_none());
    assert_eq!(reader.query_count(), 16);
}

#[cfg(test)]
#[tokio::test]
async fn baseline_member_projection_respects_native_mariadb_variable_versions_in_the_same_query() {
    for (version, member) in [("11.4.2-MariaDB", None), ("11.4.3-MariaDB", Some("q83hHHfky00d9QAi5bwmy+JVlfE="))] {
        let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
        for index in [0, 5] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [1, 6] {
            reader.io.replies[index] = Ok(vec![epoch().unwrap().remove(0).with_fields(&[(
                "native_member",
                member.map(crate::rows::Value::from).unwrap_or(crate::rows::Value::Null),
            )])]);
        }
        let capture = observe_frame(&mut reader).await;
        assert_eq!(reader.query_count(), 16);
        assert_eq!(capture.snapshot.coverage.complete_scope, member.is_some());
        let projections =
            reader.io.queries.iter().filter(|(sql, _, _)| sql.contains(" AS native_member")).collect::<Vec<_>>();
        assert_eq!(projections.len(), 2);
        for (sql, _, _) in projections {
            assert_eq!(sql.contains("@@GLOBAL.server_uid AS native_member"), member.is_some());
            assert!(!sql.contains("server_uuid"));
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn foreign_default_schema_and_cancelled_frames_close_the_same_native_owner_without_publishing_a_census() {
    for cancelled in [false, true] {
        let mut native = reader(context("2020-01-01T06:00:00.200000Z", 1));
        native.io.replies[4] = if cancelled {
            Err(CollectionStop::Cancelled.error())
        } else {
            Ok(vec![row(1, "Query", true).with_fields(&[("db", "foreign".into())])])
        };
        native.io.shutdown = Some(SourceShutdown::Unconfirmed);
        let failure = native.observe().await.err().unwrap();
        let queried = native.query_count();
        assert!(matches!(
            failure.detail,
            Some(culprit_model::ErrorDetail::CollectionStopped(
                CollectionStop::Cancelled | CollectionStop::SourceChanged
            ))
        ));
        assert!(queried <= native.budget.max_queries);
        assert_eq!(
            native.close().await,
            SourceShutdown::Unconfirmed,
            "close must retain the provided native owner, not acquire a replacement"
        );
        assert_eq!(native.query_count(), queried);
    }
}

async fn observe_frame(reader: &mut ActivityReader<Read>) -> Box<ActivityFrame<MysqlActivityPoint>> {
    let FrozenCapture::Activity(frame) = reader.observe().await.unwrap() else { panic!("native activity capture") };
    frame
}

/// Freeze and verify the actual scripted native frame before choosing an original participant.
pub(in crate::telemetry) async fn original_actor_on(
    native: Rec,
    version: &str,
    member: &str,
) -> Box<ActivityFrame<MysqlActivityPoint>> {
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    for index in [0, 5] {
        let row = reader.io.replies[index].as_mut().unwrap().remove(0);
        reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
    }
    for index in [1, 6] {
        reader.io.replies[index] =
            Ok(vec![epoch().unwrap().remove(0).with_fields(&[("native_member", member.into())])]);
    }
    reader.io.replies[4] = Ok(vec![native]);
    let frame = observe_frame(&mut reader).await;
    assert_eq!(frame.rows.len(), 1);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    frame
}

#[cfg(test)]
fn admitted(reader: &mut ActivityReader<Read>) {
    use crate::{native_profile::NativeProfile, read::test_support::Approval};
    use culprit_read::NativeProfileGuard;
    use std::sync::atomic::AtomicBool;

    let guard = NativeProfileGuard::new(Arc::new(Approval {
        active: Arc::new(AtomicBool::new(true)),
        allows_context: |context: &NativeReadContext| {
            context.has_qualified_local_owner() && context.database_writable.is_some()
        },
    }));
    reader.connector = Arc::new(
        reader.connector.with_profile(NativeProfile::builtin(guard, || Ok(true)).approved_for(measured::EVERY)),
    );
}

/// Most replicas take no writes, and an Aurora reader says it only in the second setting.
#[cfg(test)]
#[tokio::test]
async fn the_approved_poll_answers_on_a_server_that_takes_no_writes_and_says_so() {
    for setting in ["read_only", "innodb_read_only"] {
        let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
        for index in [0, 5] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[(setting, 1u64.into())])]);
        }
        admitted(&mut reader);
        let frame = observe_frame(&mut reader).await;
        assert_eq!((frame.rows.len(), frame.snapshot.database_writable), (2, Some(false)), "{setting}");
        assert!(frame.snapshot.coverage.complete_scope && reader.verify().await.unwrap());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[cfg(test)]
#[tokio::test]
async fn source_owned_baseline_admission_binds_both_supported_native_members_and_the_same_held_generation() {
    for (version, member) in
        [("8.4.6", "f54a461c-0001-4000-8000-000000000001"), ("11.8.9-MariaDB-ubu2404", "q83hHHfky00d9QAi5bwmy+JVlfE=")]
    {
        let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
        for index in [0, 5] {
            let row = reader.io.replies[index].as_mut().unwrap().remove(0);
            reader.io.replies[index] = Ok(vec![row.with_fields(&[("version", version.into())])]);
        }
        for index in [1, 6] {
            reader.io.replies[index] =
                Ok(vec![epoch().unwrap().remove(0).with_fields(&[("native_member", member.into())])]);
        }
        admitted(&mut reader);
        let frame = observe_frame(&mut reader).await;
        assert!(frame.context.has_qualified_local_owner());
        assert!(frame.snapshot.coverage.complete_scope);
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 16);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[cfg(test)]
#[tokio::test]
async fn builtin_baseline_refuses_a_missing_member_an_unsupported_version_or_an_unknown_role_before_population() {
    for case in ["missing-member", "unsupported-version", "missing-role"] {
        let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
        if case == "missing-member" {
            reader.io.replies[1] =
                Ok(vec![epoch().unwrap().remove(0).with_fields(&[("native_member", crate::rows::Value::Null)])]);
        } else {
            let (field, value) = match case {
                "unsupported-version" => ("version", "5.7.44".into()),
                "missing-role" => ("read_only", crate::rows::Value::Null),
                _ => unreachable!(),
            };
            let row = reader.io.replies[0].as_mut().unwrap().remove(0);
            reader.io.replies[0] = Ok(vec![row.with_fields(&[(field, value)])]);
        }
        admitted(&mut reader);
        assert!(reader.observe().await.is_err());
        assert!(reader.verified.is_none());
        assert!(reader.query_count() <= 11);
        assert!(
            reader.io.queries.iter().all(|(sql, _, _)| !sql.contains("FROM performance_schema.threads")),
            "no population query can borrow invalid native profile authority"
        );
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[cfg(test)]
#[tokio::test]
async fn a_poll_that_the_server_can_not_answer_says_why_and_reads_no_session() {
    use culprit_mysql_knowledge::reads::native::metadata::no_performance_schema;
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    let row = reader.io.replies[0].as_mut().unwrap().remove(0);
    reader.io.replies[0] = Ok(vec![row.with_fields(&[("performance_schema", 0u64.into())])]);
    // Then nobody asks when the server started.
    reader.io.replies.remove(1);
    admitted(&mut reader);
    let refused = reader.observe().await.err().unwrap();
    assert_eq!(refused.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()), Some(&no_performance_schema()));
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable, "only this read rests");
    assert!(reader.io.queries.iter().all(|(sql, _, _)| !sql.contains("FROM performance_schema.threads")));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[cfg(test)]
#[tokio::test]
async fn a_login_without_process_keeps_its_poll_and_is_told_that_row_locks_are_unknown() {
    let mut reader = reader(context("2020-01-01T06:00:00.200000Z", 1));
    reader.io.replies[GRANTS] = Ok(culprit_mysql_knowledge::grants::test_support::answer("SELECT"));
    admitted(&mut reader);
    let frame = observe_frame(&mut reader).await;
    assert_eq!(frame.rows.len(), 2);
    assert!(frame.rows.iter().all(|row| row.waiting_on_lock.is_none() && row.open_transactions.is_none()));
    let coverage = &frame.snapshot.coverage;
    assert_eq!(coverage.error_code, Some(culprit_model::ErrorCode::PermissionDenied));
    assert_eq!(coverage.missing_right, Some(culprit_model::MissingRight::Named { rights: vec!["PROCESS".into()] }));
    assert!(!coverage.complete_scope);
    assert!(reader.io.queries.iter().all(|(sql, _, _)| !sql.contains("INNODB_TRX")), "the server refuses it");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[test]
fn native_capture_binds_database_routes_before_opening_a_session_and_keeps_instances_independent() {
    use culprit_mysql_knowledge::{
        instance, paged_capture::MysqlSnapshotKind, read_request::CaptureSelection, reads::Flavor,
        resource_discovery::InstanceRead,
    };
    let no_database = ConnectionSpec { database: None, ..specification() };
    let instance_only = crate::MysqlProvider::new(&no_database).unwrap();
    let database = crate::MysqlProvider::new(&specification()).unwrap();
    let budget = culprit_protocol::CollectionBudget::default();
    let database_reads = || {
        [
            CaptureSelection::Activity,
            CaptureSelection::DeadlockHistory {
                from: "2020-01-01T00:00:00Z".into(),
                until: "2020-01-01T00:00:01Z".into(),
            },
            CaptureSelection::RuntimeDistributions,
            CaptureSelection::Jobs,
            CaptureSelection::Paged(MysqlSnapshotKind::Settings),
        ]
    };
    let expected = culprit_mysql_knowledge::probe::needs_database_error();
    for read in database_reads() {
        let error = instance_only.open_capture(read, &budget).err().expect("a database read requires a target");
        assert_eq!(error.code, expected.code);
        assert_eq!(error.to_string(), expected.to_string());
    }
    for read in database_reads() {
        assert!(database.open_capture(read, &budget).is_ok());
    }
    let identity = instance::resource(Flavor::Mysql, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
    let shared = CaptureSelection::Instance { identity, read: InstanceRead::NativeFailures };
    assert!(instance_only.open_capture(shared, &budget).is_ok());
}
