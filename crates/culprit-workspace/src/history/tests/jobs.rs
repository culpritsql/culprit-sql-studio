use super::*;
use crate::capture_fixtures::job_executions::JobExecutionCase;
use crate::capture_fixtures::job_executions::job_execution_evidence;
use culprit_checks::history::HISTORY_DAYS;
use culprit_core::telemetry::TelemetryRecord;
use culprit_model::{
    changes::epoch,
    events::{EventKind, EventSource},
};

#[test]
fn a_late_native_job_record_keeps_its_original_time_and_completion_in_retained_scan_history() {
    let (source, records) = job_execution_evidence(JobExecutionCase::TimescaleFailed);
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { unreachable!() };
            row
        })
        .collect();
    let read = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let expected = culprit_core::analysis::jobs::execution_projection(&read).unwrap().events.remove(0);
    let ended = chrono::DateTime::parse_from_rfc3339(expected.until.as_deref().unwrap()).unwrap();
    let mut current = demo();
    current.identity = source.target.database().cloned();
    current.server.engine = source.target.engine();
    current.server.database = source.target.database().unwrap().database.clone();
    current.set_jobs_fact(Some(read)).unwrap();
    assert_eq!(culprit_core::analysis::jobs::execution_events_snapshot(&current).unwrap(), vec![expected.clone()]);
    current.taken_at = (ended + chrono::Duration::hours(2)).to_rfc3339();
    let mut previous = current.clone();
    previous.set_jobs_fact(None).unwrap();
    previous.taken_at = (ended + chrono::Duration::hours(1)).to_rfc3339();

    let old_mark = ChangeEvent::new(EventKind::Mark, EventSource::Mark, "older-mark", &expected.at, "Earlier mark");
    let id = current.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    let events = diff_in(Some(&previous), &current, vec![old_mark.clone()], access);
    let jobs = events.iter().filter(|event| event.kind == EventKind::JobExecution).collect::<Vec<_>>();
    assert_eq!(jobs, vec![&expected]);
    assert!(!events.iter().any(|event| event.id == old_mark.id), "other scan event boundaries stay unchanged");

    current.taken_at = (ended + chrono::Duration::days(HISTORY_DAYS as i64 + 1)).to_rfc3339();
    assert!(
        diff_in(Some(&previous), &current, vec![], access).iter().all(|event| event.kind != EventKind::JobExecution)
    );
}

#[test]
fn history_checks_the_native_run_receipt_in_the_report_and_cached_sidecar() {
    let (source, records) = job_execution_evidence(JobExecutionCase::TimescaleFailed);
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("native job fixture") };
            row
        })
        .collect();
    let read = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let database = source.target.database().unwrap().clone();
    let mut scan = demo();
    scan.server.database.clone_from(&database.database);
    scan.bind_identity(database);
    scan.set_jobs_fact(Some(read)).unwrap();
    scan.id = "20261115T120100.000Z".into();
    scan.taken_at = "2026-11-15T12:01:00Z".into();
    let job = culprit_core::analysis::jobs::execution_events_snapshot(&scan).unwrap().remove(0);
    let read_timeline = |dir: &Path| {
        let end = epoch(&scan.taken_at).unwrap();
        events(dir, end - 7200.0, end + 1.0, crate::fixture_admission::fixture_roster())
    };
    let mut false_job = job.clone();
    let false_receipt = false_job.job_execution.as_mut().unwrap();
    let culprit_core::JobExecutionIdentity::Postgres(
        culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleRunIdentity::History(
            culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleHistoryIdentity { run_id, .. },
        ),
    ) = &mut false_receipt.reference.native
    else {
        panic!("Timescale history receipt");
    };
    *run_id = "93472".into();
    false_receipt.status = culprit_model::JobExecutionStatus::Succeeded;
    false_job.id =
        format!("{}:{}:{}", EventKind::JobExecution.slug(), false_receipt.reference.key().unwrap(), false_job.at,);
    assert_ne!(false_job.id, job.id, "the native jobs cannot reconcile as duplicate events");

    for cached in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut report = crate::fixture_admission::analyze_fixture(scan.clone());
        report.evidence.as_mut().unwrap().recorded_changes = vec![job.clone()];
        reports::save(dir.path(), &report).unwrap();
        if cached {
            keep_scan(dir.path(), &scan, None, std::slice::from_ref(&job));
        }
        let valid = read_timeline(dir.path()).unwrap();
        assert!(valid.contains(&job), "authentic receipt with cached={cached}");

        if cached {
            keep_scan(dir.path(), &scan, None, std::slice::from_ref(&false_job));
            let events = read_timeline(dir.path()).unwrap();
            assert!(events.contains(&job));
            assert!(!events.iter().any(|change| change.id == false_job.id));
        }

        std::fs::remove_file(path(dir.path(), &scan.id).unwrap()).unwrap();
        report.evidence.as_mut().unwrap().recorded_changes = vec![false_job.clone()];
        reports::save(dir.path(), &report).unwrap();
        if cached {
            keep_scan(dir.path(), &scan, None, std::slice::from_ref(&false_job));
        }
        assert!(read_timeline(dir.path()).is_err(), "substituted receipt with cached={cached}");
    }

    // Only the job's run needs the report. What else a scan noticed stays when nobody opens it, or nobody can.
    let dir = tempfile::tempdir().unwrap();
    let ids: Vec<_> = (0..=MAX_BACKFILL).map(|minute| format!("20261115T11{minute:02}00.000Z")).collect();
    let marked = |id: &str| ChangeEvent::new(EventKind::Code, EventSource::Database, id, &scan.taken_at, "changed");
    for id in &ids {
        std::fs::write(reports::report_path(dir.path(), id).unwrap(), "{").unwrap();
    }
    for id in &ids[..2] {
        let mut kept = scan.clone();
        kept.id.clone_from(id);
        keep_scan(dir.path(), &kept, None, &[job.clone(), marked(id)]);
    }
    let (start, end) = (epoch("2026-11-15T11:00:00Z").unwrap(), epoch(&scan.taken_at).unwrap());
    let Candidates { history, missing } =
        read_candidates(dir.path(), start, end, None, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(history.events, [marked(&ids[0]), marked(&ids[1])]);
    assert_eq!(missing.unopened, 1);
    assert_eq!(missing.unopened_until.as_deref(), Some("2026-11-15T11:00:00Z"));
    assert_eq!(missing.unreadable.len(), MAX_BACKFILL);
    assert_eq!(missing.unreadable[0].0, reports::report_path(dir.path(), &ids[1]).unwrap());
    assert_eq!(history.unread_until, None, "the oldest scan's indexes are known");
}
