use culprit_model::{error::ErrorCode, t};

use super::*;
use culprit_core::{ChangeEvent, JobExecutionEvent, JobExecutionIdentity, JobExecutionReference};
use culprit_model::changes::{CompareOptions, Period, PeriodData};
use culprit_model::{
    JobExecutionStatus,
    events::{EventKind, EventSource},
    plan::digest,
    reports::jobs::JobAcquisitionReference,
};

#[tokio::test]
async fn fractional_event_window_displays_the_bounds_used_to_select_marks() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let timeline = workspace.timeline();
    let connections = workspace.connections();
    let orders = connections.select("orders").unwrap();
    let deploy = timeline.mark(&orders, "deploy", Some("2026-03-04T13:00:00.900+01:00"), "ci").unwrap();
    timeline.mark(&orders, "build", Some("2026-03-04T12:00:00.499Z"), "ci").unwrap();
    let next = "2026-03-04T12:00:00.900000001Z";
    let after = "2026-03-04T12:00:00.900000002Z";
    timeline.mark(&orders, "verify", Some(next), "ci").unwrap();
    timeline.mark(&orders, "done", Some(after), "ci").unwrap();
    let request = EventsRequest {
        start: Some("2026-03-04T14:00:00.500+02:00".into()),
        end: Some("2026-03-04T12:00:00.900Z".into()),
        cloud: Some(false),
        ..Default::default()
    };
    let log = timeline.events(&workspace.connections().select("orders").unwrap(), &request).await.unwrap();
    assert_eq!(log.start, "2026-03-04T12:00:00.500Z");
    assert_eq!(log.end, "2026-03-04T12:00:00.900Z");
    assert_eq!(log.events.len(), 1);
    assert_eq!(log.events[0].at, log.end);
    assert_eq!(log.events[0].mark_id.as_ref(), Some(&deploy.id));

    let narrow = EventsRequest { start: Some(next.into()), end: Some(after.into()), ..request };
    let log = timeline.events(&workspace.connections().select("orders").unwrap(), &narrow).await.unwrap();
    assert_eq!(log.start, next);
    assert_eq!(log.end, after);
    assert_eq!(log.events.iter().map(|event| event.at.as_str()).collect::<Vec<_>>(), [next, after]);
}

#[tokio::test]
async fn damaged_marks_and_damaged_reports_are_named_and_hide_nothing_else() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let (timeline, connections) = (workspace.timeline(), workspace.connections());
    let orders = connections.select("orders").unwrap();
    timeline.mark(&orders, "deploy", Some("2026-03-04T12:00:00Z"), "ci").unwrap();
    let request = EventsRequest {
        start: Some("2026-03-04T11:00:00Z".into()),
        end: Some("2026-03-04T13:00:00Z".into()),
        cloud: Some(false),
        ..Default::default()
    };
    let directory = workspace.reports().directory("orders").unwrap();
    let report = directory.join("20260304T123000.000Z.json");
    std::fs::write(&report, "{").unwrap();
    let log = timeline.events(&orders, &request).await.unwrap();
    assert_eq!(log.events.len(), 1, "the mark stays");
    let said = |log: &EventLog| log.notes.iter().map(|note| note.to_string()).collect::<Vec<_>>();
    assert_eq!(
        said(&log),
        [format!(
            "The changes that 1 saved scan noticed are missing here, because its report can't be read: {}.",
            report.display()
        )]
    );

    // The scan's own events are next to the damaged report, and now it's the marks that can't be read.
    let mut scan: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    (scan.id, scan.taken_at) = ("20260304T123000.000Z".into(), "2026-03-04T12:30:00Z".into());
    let changed = ChangeEvent::new(EventKind::Code, EventSource::Database, "f", &scan.taken_at, "changed");
    history::keep_scan(&directory, &scan, None, std::slice::from_ref(&changed));
    let marks = directory.join("marks.json");
    std::fs::write(&marks, "[{").unwrap();
    let log = timeline.events(&orders, &request).await.unwrap();
    assert_eq!(log.events, [changed]);
    let error = timeline.marks("orders").unwrap_err();
    assert_eq!(said(&log), std::slice::from_ref(&error.message));
    assert!(error.message.contains(&marks.display().to_string()), "{}", error.message);
}

#[tokio::test]
async fn invalid_event_range_is_refused_before_selecting_engine_policy() {
    let home = tempfile::tempdir().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let narrow = crate::Workspace::open_in(home.path(), std::sync::Arc::new(roster));
    let full = crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    full.connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
    let expected = request.range().unwrap_err();
    for workspace in [narrow, full] {
        let error = workspace
            .timeline()
            .events(&workspace.connections().select("orders").unwrap(), &request)
            .await
            .unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
    }
}

#[tokio::test]
async fn malformed_owner_timeline_requests_refuse_before_a_stale_route() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
    let expected = serde_json::to_value(request.range().unwrap_err()).unwrap();
    let assert_structure = |result| assert_eq!(serde_json::to_value(result).unwrap(), expected);
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let route = workspace.connections().saved_route("orders").unwrap();
    let granted = workspace.agent_read("orders").unwrap();
    workspace.set_agent_access("orders", crate::AgentAccess::Off).unwrap();
    assert_structure(workspace.timeline().cloud_on(&route, &request).await.unwrap_err());
    assert_eq!(granted.events(&request).await.unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(granted.cloud_metrics(&request).await.unwrap_err().code, ErrorCode::NotFound);
}

#[tokio::test]
async fn stale_timeline_grant_cannot_read_the_replacements_marks() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let new = |input: &str| crate::NewConnection { name: "orders".into(), input: input.into(), ..Default::default() };
    workspace.connections().add(new("postgres://reader@original.example.test/orders")).unwrap();
    let read = workspace.agent_read("orders").unwrap();
    workspace.connections().replace(new("postgres://reader@replacement.example.test/orders")).unwrap();
    let request = EventsRequest { cloud: Some(false), ..Default::default() };
    workspace.timeline().mark(&workspace.connections().select("orders").unwrap(), "replacement", None, "test").unwrap();
    assert_ne!(workspace.connections().id("orders").unwrap(), read.local_capture_route().id);
    let result = read.events(&request).await;
    assert_eq!(result.unwrap_err().code, ErrorCode::NotFound);
}

#[tokio::test]
async fn timeline_refuses_a_replacement_before_it_publishes_fallback_history() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let store = crate::store::Store::new(workspace.paths());
    let mut replacement = store.get("orders").unwrap();
    replacement.id = crate::store::new_connection_id().unwrap();
    replacement.host = "replacement.example.test".into();
    crate::connection::route_change_test::change_once(move || {
        store.insert_or_replace("orders", replacement, true).unwrap();
    });
    let error = workspace
        .timeline()
        .changes(
            &workspace.connections().select("orders").unwrap(),
            &changes::ChangeRequest { cloud: Some(false), ..Default::default() },
        )
        .await
        .unwrap_err();
    assert_eq!(error.message, culprit_protocol::SessionActionTarget::changed().message);
}

#[tokio::test]
async fn a_foreign_native_job_event_is_refused_before_correlation() {
    let home = tempfile::tempdir().unwrap();
    let workspace =
        crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let info = workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let engine = workspace.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let times = ["2026-01-01T10:00:00Z", "2026-01-01T10:01:00Z", "2026-01-01T10:02:00Z", "2026-01-01T10:03:00Z"];
    let data = PeriodData {
        baseline: Period { start: times[0].into(), end: times[1].into() },
        recent: Period { start: times[1].into(), end: times[3].into() },
        ..Default::default()
    };
    let mut output = changes::compare_in(&info.name, engine, data, &CompareOptions::default());
    let job = |native| {
        let reference = JobExecutionReference {
            acquisition: JobAcquisitionReference {
                target_id: digest(b"fixture target"),
                member_id: None,
                process_generation: None,
                namespace: digest(b"fixture namespace"),
                observed_from: times[0].into(),
                observed_until: times[3].into(),
            },
            source: "fixture-jobs".into(),
            observation_key: digest(b"fixture job"),
            native,
        };
        let mut event = ChangeEvent::new(
            EventKind::JobExecution,
            EventSource::Database,
            &reference.key().unwrap(),
            times[1],
            "Fixture job",
        );
        event.until = Some(times[2].into());
        event.job_execution = Some(JobExecutionEvent { reference, status: JobExecutionStatus::InProgress });
        assert!(event.job_execution_is_valid());
        event
    };
    let foreign = job(JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
        culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
            job_id: "orders".into(),
            agent_session_id: "1".into(),
            started_without_offset: "2026-01-01T10:01:00".into(),
        },
    )));
    let events = workspace.timeline();
    let route = workspace.connections().saved_route(&info.name).unwrap();
    let request = changes::ChangeRequest { cloud: Some(false), ..Default::default() };
    let error = events.add_context(&route, &mut output, &request, vec![foreign], engine).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, t!("collection.invalid_source"));
    assert!(output.events.is_empty());

    let own = job(JobExecutionIdentity::Postgres(
        culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleRunIdentity::History(
            culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleHistoryIdentity {
                job_id: "orders".into(),
                run_id: "1".into(),
                started_at: times[1].into(),
            },
        ),
    ));
    events.add_context(&route, &mut output, &request, vec![own.clone()], engine).await.unwrap();
    assert_eq!(output.events, vec![own]);
}

#[cfg(unix)]
#[test]
fn marks_lock_failure_uses_sanitized_private_fs_io_error() {
    use culprit_model::error::FailureClass;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("CANARY_PRIVATE_HOME");
    crate::private_fs::create_dir(&home).unwrap();
    let workspace = crate::Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            ..Default::default()
        })
        .unwrap();
    let lock_path = home.join("connections.toml.lock");
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let err = workspace.timeline().marks("orders").unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(
        matches!(err.diagnostic().and_then(|d| d.class), Some(FailureClass::Io { .. })),
        "lock failure must classify as FailureClass::Io via private_fs::io_error"
    );
    assert!(!err.message.contains("CANARY_PRIVATE_HOME"));
    assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_PRIVATE_HOME"));
}
