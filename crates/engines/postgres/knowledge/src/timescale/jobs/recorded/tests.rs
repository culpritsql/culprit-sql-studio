//! What a saved run of TimescaleDB's scheduler is called, and which of them reach the timeline.
use super::*;

#[test]
fn a_saved_run_keeps_its_name_and_refuses_a_field_that_it_does_not_know() {
    for saved in [
        r#"{"kind":"timescale-history","job_id":"1001","run_id":"5","started_at":"2026-10-01T00:00:00Z"}"#,
        r#"{"kind":"timescale-error","job_id":"1001","position":1,"started_at":"2026-10-01T00:00:00Z"}"#,
    ] {
        let run: TimescaleRunIdentity = serde_json::from_str(saved).unwrap();
        assert_eq!(serde_json::to_string(&run).unwrap(), saved);
        let more = saved.replacen('{', r#"{"schema":"public","#, 1);
        assert!(serde_json::from_str::<TimescaleRunIdentity>(&more).is_err(), "{more}");
    }
    let said = TimescaleRunDiagnostics::State(TimescaleExecutionDiagnostics { sql_state: Some("40P01".into()) });
    let mut saved = serde_json::to_value(&said).unwrap();
    assert_eq!(saved, serde_json::json!({ "kind": "postgres", "sql_state": "40P01" }));
    assert_eq!(serde_json::from_value::<TimescaleRunDiagnostics>(saved.clone()).unwrap(), said);
    saved["schema"] = "public".into();
    assert!(serde_json::from_value::<TimescaleRunDiagnostics>(saved).is_err());
}

#[test]
fn only_a_run_with_a_number_of_its_own_reaches_the_timeline() {
    let started_at = "2026-10-01T00:00:00Z".to_owned();
    let run = TimescaleRunIdentity::History(TimescaleHistoryIdentity {
        job_id: "1001".into(),
        run_id: "5".into(),
        started_at: started_at.clone(),
    });
    let subject = run.subject().unwrap();
    assert_eq!((subject.id.as_ref(), subject.kind), ("1001", JobExecutionKind::Run));
    assert!(matches!(subject.timeline, JobTimeline::RecordedStart(at) if at == started_at));
    let error = |position| {
        TimescaleRunIdentity::Error(TimescaleErrorIdentity {
            job_id: "1001".into(),
            position,
            started_at: started_at.clone(),
        })
    };
    assert!(matches!(error(1).subject().unwrap().timeline, JobTimeline::Unplaced));
    assert!(error(0).subject().is_none());
}
