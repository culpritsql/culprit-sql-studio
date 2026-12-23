//! Composed SQL Server deadlock-history tests driven through the installed SQL Server binding.

use super::*;
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::SourceState, error::ErrorCode, error_detail::CollectionStop, time::SourceContinuity};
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
    NativeRow::of(&[
        ("file_name", Val::Text("/var/opt/mssql/log/system_health_0_134388425128000000.xel".into())),
        ("file_offset", Val::Int(512)),
        ("at", Val::Text(at.into())),
        ("event_xml", Val::Text(xml.into())),
    ])
}

fn shared_rows() -> Vec<NativeRow> {
    let at = "2020-01-01T06:00:01.1234567Z";
    let named = shared_event_xml(at);
    let unnamed = shared_event_xml("2020-01-01T06:00:01.1234568Z").replace(r#" currentdbname="shop""#, "");
    vec![file_row(at, &named), file_row("2020-01-01T06:00:01.1234568Z", &unnamed)]
}

fn shared_replies(
    events: Vec<NativeRow>,
    verified: Vec<NativeRow>,
    final_configuration: Vec<NativeRow>,
    final_instance: NativeRow,
) -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![shared_configuration()]),
        Ok(events),
        Ok(verified),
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
    let row = export_roundtrip(&description, "observation", records[0].clone());
    assert!(row.record_id.is_some());
    assert!(next_cursor.is_some());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::DeadlockEvents, next_cursor.as_deref()).await.unwrap()
    else {
        panic!("page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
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

async fn profiled_database_record(physical: &str, created: &str, event: String) -> String {
    let mut request = db_request();
    request.budget = culprit_mssql_provider::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
    let profile = builtin_admission(&request, || true);
    let identity = replace(&db_identity(), &[("physical_incarnation", Val::Text(physical.into()))]);
    let target = db_target(&[event]);
    let (mut source, trace) = safety_source(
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
        ],
        &request,
        &profile,
        Some(1),
    );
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
    record.record_id.unwrap()
}

#[tokio::test]
async fn active_database_deadlocks_have_stable_export_ids_scoped_to_native_occurrences() {
    let created = "2020-01-01T05:00:00.6133333";
    let same_session = "2020-01-01T05:00:00.6200000";
    let first = profiled_database_record("physical", created, db_event(1)).await;
    assert_eq!(first, profiled_database_record("physical", same_session, db_event(1)).await);
    assert_ne!(first, profiled_database_record("new-physical", created, db_event(1)).await);
    assert_ne!(first, profiled_database_record("physical", created, db_event(2)).await);
    let later = db_event(1).replace("06:00:30.1533333Z", "06:00:30.1533334Z");
    assert_ne!(first, profiled_database_record("physical", "2020-01-01T05:30:00", later).await);
}

#[tokio::test]
async fn exceeding_the_native_event_cap_does_not_turn_latest_n_into_successful_history() {
    let mut request = db_request();
    request.budget.max_snapshot_rows = 1;
    let (mut source, _) = source(db_replies(vec![db_event(1), db_event(2)], vec![]), &request, None);
    source.describe().await.unwrap();
    let error = source.read_page(TelemetryStream::DeadlockEvents, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert!(source.finish().await.is_err());
}

#[tokio::test]
async fn cancelling_a_target_read_retains_the_native_owner_until_explicit_close() {
    let (mut source, trace) = source(db_replies(vec![db_event(1)], vec![]), &db_request(), None);
    trace.pause_on_query(6);
    trace.unconfirmed_shutdown();
    source.describe().await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            source.read_page(TelemetryStream::DeadlockEvents, None),
        )
        .await
        .is_err()
    );
    assert_eq!(trace.calls().len(), 6);
    assert_eq!(trace.close_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(trace.close_count(), 1);
    assert!(source.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
    assert_eq!(trace.calls().len(), 6);
}

#[tokio::test]
async fn revoked_approval_precedes_cursor_validation_and_blocks_buffered_events() {
    let active = Arc::new(AtomicBool::new(true));
    let admission_active = active.clone();
    let mut request = db_request();
    request.budget = culprit_mssql_provider::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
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
    request.budget = culprit_mssql_provider::capture_budgets::bounded("mssql.deadlock-history", &request.budget);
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
    let (mut source, trace) = source(
        shared_replies(rows.clone(), rows, vec![shared_configuration()], instance_metadata()),
        &shared_request(),
        None,
    );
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

#[tokio::test]
async fn current_process_and_xe_witness_do_not_relabel_the_generation_of_an_older_rollover_event() {
    let at = "2019-01-01T06:00:01Z";
    let rows = vec![file_row(at, &shared_event_xml(at))];
    let mut request = shared_request();
    request.selection = CollectionSelection::DeadlockHistory {
        from: "2019-01-01T06:00:00Z".into(),
        until: "2019-01-01T06:01:00Z".into(),
    };
    let (mut source, _) =
        source(shared_replies(rows.clone(), rows, vec![shared_configuration()], instance_metadata()), &request, None);
    let description = source.describe().await.unwrap();
    let records = drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
    assert_eq!(records.len(), 1);
    let TelemetryRecord::Deadlock(row) = &records[0] else { panic!() };
    assert_eq!(row.at, "2019-01-01T06:00:01.000000000Z");
    assert!(!description.observation.events().unwrap().history_complete);
    assert_eq!(description.continuity, SourceContinuity::Unverified);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_native_process_or_persistent_file_configuration_prevents_completed_capture() {
    for changed in ["process", "catalog-session", "target", "file", "dropped"] {
        let mut final_configuration = shared_configuration();
        let mut final_instance = instance_metadata();
        match changed {
            "process" => final_instance = replace(&final_instance, &[("process_id", Val::Int(43))]),
            "catalog-session" => {
                final_configuration = replace(&final_configuration, &[("event_session_id", Val::Int(2))])
            }
            "target" => final_configuration = replace(&final_configuration, &[("target_id", Val::Int(2))]),
            "file" => {
                final_configuration = replace(
                    &final_configuration,
                    &[("file_path", Val::Text("/var/opt/mssql/log/another-health.xel".into()))],
                )
            }
            "dropped" => {}
            _ => unreachable!(),
        }
        let final_configuration = if changed == "dropped" { vec![] } else { vec![final_configuration] };
        let (mut source, _) = source(
            shared_replies(shared_rows(), shared_rows(), final_configuration, final_instance),
            &shared_request(),
            None,
        );
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
        let completion = source.finish().await;
        let shutdown = source.close().await;
        if changed == "dropped" {
            assert_eq!(completion.unwrap_err().code, ErrorCode::Unsupported);
        } else {
            assert_eq!(completion.unwrap(), SourceCompletion::Changed, "{changed}");
        }
        assert_eq!(shutdown, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_or_relative_native_configuration_and_wrong_subject_never_trigger_runtime_target_fallback() {
    let (mut source, trace) = source(
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![replace(&shared_configuration(), &[("file_path", Val::Text("system_health.xel".into()))])]),
        ],
        &shared_request(),
        None,
    );
    assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(trace.calls().len(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let mut foreign = shared_request();
    let CollectionSubject::Shared { resource } = &mut foreign.subject else { panic!() };
    resource.native.id = "foreign-native-instance".into();
    let (mut source, trace) =
        super::source(vec![Ok(vec![instance_metadata()]), Ok(vec![instance_epoch(100)])], &foreign, None);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(trace.calls().len(), 2);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unsupported_native_file_timestamp_profiles_stop_before_configuration_or_file_dispatch() {
    for major in ["11", "13"] {
        let (mut source, trace) = source(
            vec![
                Ok(vec![replace(&instance_metadata(), &[("major", Val::Text(major.into()))])]),
                Ok(vec![instance_epoch(100)]),
            ],
            &shared_request(),
            None,
        );
        assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(trace.calls().len(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn event_overflow_malformed_graphs_and_late_membership_change_never_become_complete_history() {
    let mut bounded = shared_request();
    bounded.budget.max_snapshot_rows = 1;
    let (mut source, _) = source(
        shared_replies(shared_rows(), vec![], vec![shared_configuration()], instance_metadata()),
        &bounded,
        None,
    );
    source.describe().await.unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap_err()),
        CollectionStop::RowLimit
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let bad = file_row("2020-01-01T06:00:01Z", &KEY_LOOKUP_XDL.replace("</deadlock>", ""));
    let (mut source, _) = super::source(
        shared_replies(vec![bad], vec![], vec![shared_configuration()], instance_metadata()),
        &shared_request(),
        None,
    );
    source.describe().await.unwrap();
    assert!(source.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let (mut source, _) = super::source(
        shared_replies(vec![shared_rows().remove(0)], shared_rows(), vec![shared_configuration()], instance_metadata()),
        &shared_request(),
        None,
    );
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::DeadlockEvents).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancellation_keeps_the_same_original_reader_and_unconfirmed_close_remains_failure() {
    let (mut source, trace) = source(
        shared_replies(shared_rows(), vec![], vec![shared_configuration()], instance_metadata()),
        &shared_request(),
        None,
    );
    trace.pause_on_query(4);
    trace.unconfirmed_shutdown();
    source.describe().await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            source.read_page(TelemetryStream::DeadlockEvents, None),
        )
        .await
        .is_err()
    );
    assert_eq!(trace.calls().len(), 4);
    assert_eq!(trace.close_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
    assert_eq!(trace.calls().len(), 4);
}

#[test]
fn pool_subject_is_rejected_for_deadlock_history() {
    let mut unsupported = shared_request();
    let CollectionSubject::Shared { resource } = &mut unsupported.subject else { panic!() };
    resource.kind = SharedResourceKind::Pool;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&unsupported)).is_err());
}
