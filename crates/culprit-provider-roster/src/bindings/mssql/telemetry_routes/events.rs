//! Composed SQL Server deadlock-history tests driven through the installed SQL Server binding.

use super::*;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::SourceState, error::ErrorCode, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::resources::reads::history::fixture::instance_pressure_row;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition, SourceShutdown, TelemetryStream,
};
use std::sync::atomic::{AtomicBool, Ordering};

const KEY_LOOKUP_XDL: &str = r#"<deadlock-list><deadlock victim="process61">
 <process-list>
  <process id="process61" spid="61" lockMode="S" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="web-1" clientapp="orders-api" logused="0">
   <executionStack><frame procname="adhoc" line="1">SELECT id, name, segment FROM shop.customers WHERE email = @P1</frame></executionStack>
   <inputbuf>(@P1 nvarchar(200))SELECT id, name, segment FROM shop.customers WHERE email = @P1</inputbuf>
  </process>
  <process id="process64" spid="64" lockMode="X" isolationlevel="read committed (2)" currentdbname="shop" loginname="app" hostname="worker-2" clientapp="billing" logused="1240">
   <executionStack><frame procname="adhoc" line="1">UPDATE shop.customers SET email = @P1 WHERE id = @P2</frame></executionStack>
   <inputbuf />
  </process>
 </process-list>
 <resource-list>
  <keylock hobtid="1" dbid="5" objectname="shop.shop.customers" indexname="ix_customers_email" id="lock1" mode="X">
   <owner-list><owner id="process64" mode="X"/></owner-list>
   <waiter-list><waiter id="process61" mode="S" requestType="wait"/></waiter-list>
  </keylock>
  <keylock hobtid="2" dbid="5" objectname="shop.shop.customers" indexname="PK_customers" id="lock2" mode="S">
   <owner-list><owner id="process61" mode="S"/></owner-list>
   <waiter-list><waiter id="process64" mode="X" requestType="wait"/></waiter-list>
  </keylock>
 </resource-list>
</deadlock></deadlock-list>"#;

fn db_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::DeadlockHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            after: None,
        },
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

fn shared_request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
                native: NativeIdentity::new(r"fixture-machine\NATIVE").qualified("kind", "sql-server-instance"),
            },
        },
        selection: CollectionSelection::DeadlockHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            after: None,
        },
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

fn db_identity() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("db".into())),
        ("incarnation", Val::Text("logical".into())),
        ("physical_incarnation", Val::Text("physical".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
}

fn db_server() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("db", Val::Text("db".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

fn db_configuration() -> NativeRow {
    NativeRow::of(&[
        ("event_session_id", Val::Int(4)),
        ("event_id", Val::Int(1)),
        ("target_id", Val::Int(3)),
        ("session_key", Val::Text("a".repeat(64))),
        ("created", Val::Text("2020-01-01T05:00:00.1533333".into())),
        ("memory_kib", Val::Int(1024)),
        ("maximum_events", Val::Int(256)),
    ])
}

fn db_event(sequence: u64) -> String {
    format!(
        r#"<event name="database_xml_deadlock_report" package="sqlserver" timestamp="2020-01-01T06:00:30.1533333Z"><action name="event_sequence" package="package0"><value>{sequence}</value></action><data name="xml_report"><value><deadlock><victim-list><victimProcess id="p1"/></victim-list><process-list><process id="p1" spid="20" loginname="private-user" hostname="private-host"><inputbuf>SELECT N'private-deadlock-canary'</inputbuf></process><process id="p2" spid="21"><inputbuf>SELECT 1</inputbuf></process></process-list><resource-list><keylock id="r1" objectname="dbo.orders"><owner-list><owner id="p2" mode="X"/></owner-list><waiter-list><waiter id="p1" mode="S"/></waiter-list></keylock></resource-list></deadlock></value></data></event>"#
    )
}

fn db_target(events: &[String]) -> NativeRow {
    let xml = format!(
        r#"<RingBufferTarget truncated="0" totalEventsProcessed="{0}" eventCount="{0}" droppedCount="0">{1}</RingBufferTarget>"#,
        events.len(),
        events.join("")
    );
    NativeRow::of(&[
        ("target_bytes", Val::Int(xml.encode_utf16().count() as i64 * 2)),
        ("target_xml", Val::Text(xml)),
        ("execution_count", Val::Int(events.len() as i64)),
        ("dropped_event_count", Val::Int(0)),
        ("dropped_buffer_count", Val::Int(0)),
    ])
}

fn db_pressure() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T06:01:45Z".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(20.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(10.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
    ])
}

fn db_replies(events: Vec<String>, verified: Vec<String>) -> Replies {
    vec![
        Ok(vec![db_server()]),
        Ok(vec![db_identity()]),
        Ok(vec![db_server()]),
        Ok(vec![db_configuration()]),
        Ok(vec![db_pressure()]),
        Ok(vec![db_target(&events)]),
        Ok(vec![db_identity()]),
        Ok(vec![db_pressure()]),
        Ok(vec![db_target(&verified)]),
    ]
}

fn shared_configuration() -> NativeRow {
    NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("event_session_id", Val::Int(1)),
        ("target_id", Val::Int(1)),
        ("target_package", Val::Text("package0".into())),
        ("file_path_type", Val::Text("nvarchar".into())),
        ("file_path_bytes", Val::Int(82)),
        ("file_path", Val::Text("/var/opt/mssql/log/system_health.xel".into())),
        ("max_file_size_mb", Val::Int(5)),
        ("max_rollover_files", Val::Int(4)),
    ])
}

fn shared_event_xml(at: &str) -> String {
    format!(
        r#"<event name="xml_deadlock_report" timestamp="{at}"><data name="xml_report"><value>{}</value></data></event>"#,
        KEY_LOOKUP_XDL.replace("<deadlock-list>", "").replace("</deadlock-list>", "")
    )
}

fn file_row(at: &str, xml: &str) -> NativeRow {
    let file = || Val::Text("/var/opt/mssql/log/system_health_0_134388425128000000.xel".into());
    NativeRow::of(&[
        ("end_path", file()),
        ("end_offset", Val::Int(512)),
        ("missing_until", Val::Null),
        ("event_path", file()),
        ("event_start", Val::Null),
        ("file_name", file()),
        ("file_offset", Val::Int(512)),
        ("at", Val::Text(at.into())),
        ("event_bytes", Val::Int(xml.encode_utf16().count() as i64 * 2)),
        ("event_xml", Val::Text(xml.into())),
    ])
}

/// The files were read to their end, and there was no deadlock.
fn no_file_row() -> NativeRow {
    replace(&file_row("", ""), &[("event_path", Val::Null)])
}

fn shared_rows() -> Vec<NativeRow> {
    let at = "2020-01-01T06:00:01.1234567Z";
    let named = shared_event_xml(at);
    let unnamed = shared_event_xml("2020-01-01T06:00:01.1234568Z").replace(r#" currentdbname="shop""#, "");
    vec![file_row(at, &named), file_row("2020-01-01T06:00:01.1234568Z", &unnamed)]
}

fn shared_replies(events: Vec<NativeRow>, final_configuration: Vec<NativeRow>, final_instance: NativeRow) -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![shared_configuration()]),
        Ok(vec![instance_pressure_row()]),
        Ok(events),
        Ok(final_configuration),
        Ok(vec![replace(&final_instance, &[("observed_at", Val::Text("2020-01-01T06:03:00Z".into()))])]),
        Ok(vec![instance_epoch(100)]),
    ]
}

#[tokio::test]
async fn bounded_event_pages_recheck_native_membership_and_never_claim_complete_retention() {
    let request = db_request();
    let (mut source, _) =
        source(db_replies(vec![db_event(1), db_event(2)], vec![db_event(1), db_event(2)]), &request, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    assert!(!description.observation.events().unwrap().history_complete);
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
    else {
        panic!("page")
    };
    assert_eq!(records.len(), 1);
    let encoded = serde_json::to_string(&records).unwrap();
    assert!(!encoded.contains("private-deadlock-canary"), "a value from a deadlock's statement left: {encoded}");
    for name in ["private-host", "private-user"] {
        assert!(encoded.contains(name), "{name} names a session in the deadlock: {encoded}");
    }
    let first = export_roundtrip(&description, "observation", records[0].clone());
    assert!(first.record_id.is_some());
    assert!(next_cursor.is_some());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::DeadlockEvents, next_cursor.as_deref()).await.unwrap()
    else {
        panic!("page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let copy = export_roundtrip(&description, "observation", records[0].clone());
    assert_ne!(copy.record_id, first.record_id, "a second copy in one read is a row of its own");
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn late_or_changed_events_prevent_complete_observation_commit() {
    let (mut source, _) = source(db_replies(vec![db_event(1)], vec![db_event(1), db_event(2)]), &db_request(), None);
    source.describe().await.unwrap();
    source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
}

/// The database by its own ID and by that of the copy that answers, which a failover changes.
type Incarnations = [&'static str; 2];
const ORIGINAL: Incarnations = ["logical", "physical"];

/// Under approval, the server's clock is read once more.
fn approved_database_replies([logical, physical]: Incarnations, created: &str, event: String) -> Replies {
    let incarnations =
        [("incarnation", Val::Text(logical.into())), ("physical_incarnation", Val::Text(physical.into()))];
    let identity = replace(&db_identity(), &incarnations);
    let target = db_target(&[event]);
    vec![
        Ok(vec![db_server()]),
        Ok(vec![identity.clone()]),
        Ok(vec![db_server()]),
        Ok(vec![replace(&db_configuration(), &[("created", Val::Text(created.into()))])]),
        Ok(vec![db_pressure()]),
        Ok(vec![target.clone()]),
        Ok(vec![identity]),
        Ok(vec![replace(&db_server(), &[("observed_at", Val::Text("2020-01-01T06:02:05Z".into()))])]),
        Ok(vec![db_pressure()]),
        Ok(vec![target]),
    ]
}

pub(super) fn quiet_replies(shared: bool) -> Replies {
    if shared {
        shared_replies(vec![no_file_row()], vec![shared_configuration()], instance_metadata())
    } else {
        approved_database_replies(ORIGINAL, "2020-01-01T05:00:00.6133333", db_event(1))
    }
}

async fn profiled_database_record(database: Incarnations, created: &str, event: String) -> String {
    let mut request = db_request();
    request.budget = culprit_mssql_host::native::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
    let profile = builtin_admission(&request, || true);
    let (mut source, trace) =
        safety_source(approved_database_replies(database, created, event), &request, &profile, Some(1));
    let description = source.describe().await.unwrap();
    let history = description.observation.events().unwrap();
    assert!(!history.history_complete && history.retained_from.is_none() && history.unavailable_error.is_none());
    assert!(matches!(
        diagnostic_original_input_qualification(Some(&description)),
        DiagnosticInputQualification::Qualified { .. }
    ));
    let mut records = drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
    assert_eq!(records.len(), 1);
    let record = export_roundtrip(&description, "database-deadlock", records.pop().unwrap());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    record.record_id.unwrap().as_str().to_owned()
}

#[tokio::test]
async fn a_deadlock_keeps_its_id_in_every_read_and_no_other_one_gets_it() {
    let created = "2020-01-01T05:00:00.6133333";
    let first = profiled_database_record(ORIGINAL, created, db_event(1)).await;
    for (case, database, created, event) in [
        ("the event session was created anew", ORIGINAL, "2020-01-01T05:30:00", db_event(1)),
        ("another copy of the database answers", ["logical", "new-physical"], created, db_event(1)),
        ("the event has another number", ORIGINAL, created, db_event(2)),
    ] {
        assert_eq!(profiled_database_record(database, created, event).await, first, "{case}");
    }
    let other = |was: &str, is: &str| {
        let event = db_event(1);
        assert!(event.contains(was), "{was}");
        event.replace(was, is)
    };
    for (case, database, event) in [
        ("another database", ["other", "other-physical"], db_event(1)),
        ("a moment later", ORIGINAL, other("06:00:30.1533333Z", "06:00:30.1533334Z")),
        ("another session", ORIGINAL, other(r#"spid="21""#, r#"spid="22""#)),
        ("another victim", ORIGINAL, other(r#"<victimProcess id="p1"/>"#, r#"<victimProcess id="p2"/>"#)),
        ("another lock", ORIGINAL, other(r#"keylock id="r1""#, r#"keylock id="r2""#)),
    ] {
        assert_ne!(profiled_database_record(database, created, event).await, first, "{case}");
    }
}

#[tokio::test]
async fn revoked_approval_precedes_cursor_validation_and_blocks_buffered_events() {
    let active = Arc::new(AtomicBool::new(true));
    let admission_active = active.clone();
    let mut request = db_request();
    request.budget = culprit_mssql_host::native::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
    let profile = builtin_admission(&request, move || admission_active.load(Ordering::Acquire));
    let (mut source, _) =
        safety_source(db_replies(vec![db_event(1), db_event(2)], vec![]), &request, &profile, Some(1));
    source.describe().await.unwrap();
    let CollectionRead::Page { records, next_cursor: Some(cursor) } =
        source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
    else {
        panic!("expected a buffered second page")
    };
    assert_eq!(records.len(), 1);
    let queries = source.query_count();
    active.store(false, Ordering::Release);
    for next in ["incorrect", cursor.as_str()] {
        let error = source.read_page(TelemetryStream::DeadlockEvents, Some(next)).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
    active.store(true, Ordering::Release);
    let error = source.read_page(TelemetryStream::DeadlockEvents, Some(&cursor)).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), queries);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unconfigured_database_session_records_unavailable_coverage_under_standard_without_claiming_empty_history() {
    let mut request = db_request();
    request.budget = culprit_mssql_host::native::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
    let profile = builtin_admission(&request, || true);
    let (mut source, _) = safety_source(
        vec![
            Ok(vec![db_server()]),
            Ok(vec![db_identity()]),
            Ok(vec![db_server()]),
            Ok(vec![]),
            Ok(vec![db_identity()]),
            Ok(vec![replace(&db_server(), &[("observed_at", Val::Text("2020-01-01T06:02:05Z".into()))])]),
            Ok(vec![]),
        ],
        &request,
        &profile,
        Some(1),
    );
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.events().unwrap().unavailable_error, Some(ErrorCode::Unsupported));
    assert_eq!(description.observation.native_coverage_state().unwrap(), Some(SourceState::Unavailable));
    assert_eq!(
        diagnostic_original_input_qualification(Some(&description)),
        DiagnosticInputQualification::Ineligible {
            reason: culprit_protocol::DiagnosticInputIneligibility::OriginalSourceUnavailable
        }
    );
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
    else {
        panic!("empty unavailable page")
    };
    assert!(records.is_empty());
    assert!(next_cursor.is_none());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn shared_original_source_keeps_named_other_and_unresolved_graphs_without_a_database_owner_or_complete_history() {
    let rows = shared_rows();
    let (mut source, trace) =
        source(shared_replies(rows, vec![shared_configuration()], instance_metadata()), &shared_request(), None);
    assert_eq!(source.query_count(), 0);
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
    assert!(matches!(description.target, CollectionTarget::Shared(_)));
    assert!(matches!(description.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    assert!(!CollectionSubject::Database.accepts(&description.target));
    assert_eq!(description.continuity, SourceContinuity::Unverified);
    let history = description.observation.events().unwrap();
    assert!(!history.history_complete && history.retained_from.is_none());
    assert_eq!(records.len(), 2);
    for record in &records {
        export_roundtrip(&description, "shared-original-deadlocks", record.clone());
    }
    let TelemetryRecord::Deadlock(first) = &records[0] else { panic!() };
    let TelemetryRecord::Deadlock(second) = &records[1] else { panic!() };
    assert_ne!(first.position, second.position, "fractional native clocks remain event identity");
    assert!(first.processes.iter().all(|process| process.database.is_some()));
    assert!(second.processes.iter().all(|process| process.database.is_none()));
    assert!(records.iter().all(|record| matches!(
        record,
        TelemetryRecord::Deadlock(row)
            if row.processes.iter().all(|process| process.login.is_some() && process.host.is_some() && process.application.is_some())
    )));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 8);
    assert!(trace.calls().iter().all(|call| !call.sql.contains("sys.dm_xe_sessions")));
    assert_eq!(trace.close_count(), 1);
    assert!(trace.calls().iter().all(|call| !call.sql.contains("dm_xe_session_targets")));
    assert!(trace.calls().iter().all(|call| !call.sql.contains("dm_xe_database_session_targets")));
}

/// A window covers the end of the last one once more, because SQL Server writes some deadlocks late.
#[tokio::test]
async fn a_deadlock_in_two_windows_is_reported_once_and_has_one_id_if_the_collector_forgot_the_first() {
    let read = async |until: &str, position: Option<String>| {
        let mut request = shared_request();
        let CollectionSelection::DeadlockHistory { until: end, after, .. } = &mut request.selection else { panic!() };
        (*end, *after) = (until.into(), position);
        let replies = shared_replies(shared_rows(), vec![shared_configuration()], instance_metadata());
        let (mut source, _) = source(replies, &request, None);
        let description = source.describe().await.unwrap();
        let next = description.observation.events().unwrap().next.clone();
        let records = drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        let ids = records.into_iter().map(|record| export_roundtrip(&description, until, record).record_id.unwrap());
        (ids.collect::<Vec<_>>(), next)
    };
    let (first, position) = read("2020-01-01T06:01:00Z", None).await;
    assert_eq!(first.len(), 2);
    let (second, _) = read("2020-01-01T06:01:50Z", position).await;
    assert_eq!(second, <[String; 0]>::default());
    // Both warehouses keep one row for each of these IDs.
    let (forgotten, _) = read("2020-01-01T06:01:50Z", None).await;
    assert_eq!(forgotten, first);
}

#[test]
fn pool_subject_is_rejected_for_deadlock_history() {
    let mut unsupported = shared_request();
    let CollectionSubject::Shared { resource } = &mut unsupported.subject else { panic!() };
    resource.kind = SharedResourceKind::Pool;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&unsupported)).is_err());
}
