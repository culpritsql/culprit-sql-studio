//! What a saved run of SQL Server Agent is called, and which clock it may use.
use super::*;

fn active(from: Option<&str>, until: Option<&str>) -> AgentRunTime {
    AgentRunTime::Active(AgentActiveTime {
        observed_from: from.map(str::to_owned),
        observed_at: "2026-10-01T00:00:02Z".into(),
        observed_until: until.map(str::to_owned),
        started_without_offset: "2026-10-01T02:00:00.000".into(),
        last_executed_step_id: None,
        last_executed_step_without_offset: None,
    })
}

fn history() -> AgentRunTime {
    AgentRunTime::History(AgentHistoryTime {
        run_date: "20261001".into(),
        run_time: "20000".into(),
        run_duration: "5".into(),
        started_without_offset: Some("2026-10-01T02:00:00".into()),
        duration_seconds: Some("5".into()),
        history_written_time: false,
    })
}

#[test]
fn a_saved_run_keeps_its_name_and_refuses_a_field_that_it_does_not_know() {
    for saved in [
        r#"{"kind":"mssql-agent-history","job_id":"a","history_id":"12","step_id":"0","run_date":"20261001","run_time":"20000"}"#,
        r#"{"kind":"mssql-agent-active","job_id":"a","agent_session_id":"7","started_without_offset":"2026-10-01T02:00:00.000"}"#,
    ] {
        let run: AgentRunIdentity = serde_json::from_str(saved).unwrap();
        assert_eq!(serde_json::to_string(&run).unwrap(), saved);
        let more = saved.replacen('{', r#"{"position":1,"#, 1);
        assert!(serde_json::from_str::<AgentRunIdentity>(&more).is_err(), "{more}");
    }
    for (clock, kind) in [(active(None, None), "mssql-agent-active"), (history(), "mssql-local")] {
        let mut saved = serde_json::to_value(&clock).unwrap();
        assert_eq!(saved["kind"], kind);
        assert_eq!(serde_json::from_value::<AgentRunTime>(saved.clone()).unwrap(), clock);
        saved["position"] = 1.into();
        assert!(serde_json::from_value::<AgentRunTime>(saved).is_err(), "{kind}");
    }
    let said = AgentRunDiagnostics::Message(AgentExecutionDiagnostics {
        sql_message_id: "1205".into(),
        sql_severity: "13".into(),
        retries_attempted: "0".into(),
        native_status: 0,
    });
    let mut saved = serde_json::to_value(&said).unwrap();
    assert_eq!(saved["kind"], "mssql");
    assert_eq!(serde_json::from_value::<AgentRunDiagnostics>(saved.clone()).unwrap(), said);
    saved["position"] = 1.into();
    assert!(serde_json::from_value::<AgentRunDiagnostics>(saved).is_err());
}

#[test]
fn only_an_active_run_that_culprit_saw_from_both_sides_has_a_window() {
    let (from, until) = ("2026-10-01T00:00:01Z", "2026-10-01T00:00:03Z");
    assert_eq!(active(Some(from), Some(until)).active_window(), Some((from, until)));
    assert_eq!(active(Some(from), None).active_window(), None);
    assert_eq!(active(None, Some(until)).active_window(), None);
    assert_eq!(history().active_window(), None, "A local start time is no window in UTC");
}

#[test]
fn a_summary_and_a_step_are_told_apart_and_only_an_active_run_reaches_the_timeline() {
    let run = |step: &str| {
        AgentRunIdentity::History(AgentHistoryIdentity {
            job_id: "a".into(),
            history_id: "12".into(),
            step_id: step.into(),
            run_date: "20261001".into(),
            run_time: "20000".into(),
        })
    };
    for (step, kind) in [("0", JobExecutionKind::Summary), ("2", JobExecutionKind::Step)] {
        let run = run(step);
        let subject = run.subject().unwrap();
        assert_eq!((subject.id.as_ref(), subject.kind), ("a", kind));
        assert!(matches!(subject.timeline, JobTimeline::Unplaced));
    }
    assert!(run("").subject().is_none());
    let active = |started: &str| {
        AgentRunIdentity::Active(AgentActiveIdentity {
            job_id: "a".into(),
            agent_session_id: "7".into(),
            started_without_offset: started.into(),
        })
    };
    let local = active("2026-10-01T02:00:00.000");
    assert!(matches!(local.subject().unwrap().timeline, JobTimeline::ObservedActive));
    assert!(active("2026-10-01T02:00:00.000Z").subject().is_none(), "Agent has no UTC start time to give");
}
