use super::*;
use crate::capture_fixtures::mssql_agent_jobs::MssqlAgentJobsCase;
use crate::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence;
use culprit_core::telemetry::*;
use culprit_protocol::declared_reads::ReadRow;
#[test]
fn agent_brief_preserves_exact_native_tokens_scope_limits_and_safe_verification_from_one_pure_report() {
    let (source, records) = mssql_agent_jobs_evidence(MssqlAgentJobsCase::Failed);
    let rows = records
        .into_iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { panic!() };
            row
        })
        .collect();
    let read = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let report = culprit_core::analysis::jobs::explain(
        &read,
        culprit_model::engine_access::EngineAccess::admitted(
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
        ),
        &roster,
    )
    .unwrap();
    let text = rendered_jobs(&report, &roster);
    assert!(text.contains("250101"));
    assert!(serde_json::to_string(&report).unwrap().contains("2147483647"));
    assert!(!text.contains("2147483647"));
    assert!(text.contains(&report.context.observed_from));
    assert!(text.contains(&report.context.observed_until));
    for limitation in &report.limitations {
        assert!(text.contains(limitation.as_str()));
    }
    assert_guidance_is_included(&text, &report.entries[0].row.entry);
    assert!(!text.contains("sp_start_job"));
    assert!(!text.contains("THROW"));
}

#[test]
fn scheduled_event_brief_uses_canonical_status_and_escapes_native_controls_without_sql_or_proof_payloads() {
    use crate::capture_fixtures::mysql_events::MysqlEventsCase;
    use crate::capture_fixtures::mysql_events::mysql_events_evidence;
    let (source, records) = mysql_events_evidence(MysqlEventsCase::Disabled);
    let mut rows = records
        .into_iter()
        .map(|row| {
            let TelemetryRecord::Operational(row) = row else { unreachable!() };
            row
        })
        .collect::<Vec<_>>();
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MysqlScheduledEvent(event),
    )) = &mut rows[0].body
    else {
        unreachable!()
    };
    event.name = "夜\\r\n\u{1b}[31m private-native-event".into();
    rows[0].key = event.key().unwrap();
    let read = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let report = culprit_core::analysis::jobs::explain(
        &read,
        culprit_model::engine_access::EngineAccess::admitted(roster.require(&read.engine()).unwrap()),
        &roster,
    )
    .unwrap();
    let text = rendered_jobs(&report, &roster);
    assert!(text.contains("夜"));
    assert!(text.contains("\\n"));
    assert!(text.contains("\\u{1b}"));
    assert!(!text.contains('\u{1b}'));
    assert_guidance_is_included(&text, &report.entries[0].row.entry);
    assert!(text.contains(&culprit_model::t!("view.mysql_events.limit.outcome")));
    for forbidden in ["EVENT_DEFINITION", "DEFINER", "SHOW CREATE EVENT", "payload_sha256"] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn job_execution_briefs_keep_scope_and_placement_when_retained_local_rows_cannot_enter_a_timeline() {
    use crate::capture_fixtures::job_executions::JobExecutionCase;
    use crate::capture_fixtures::job_executions::job_execution_evidence;
    for case in
        [JobExecutionCase::AgentSummaryAndRetries, JobExecutionCase::TimescaleFailed, JobExecutionCase::TimescaleDenied]
    {
        let (source, records) = job_execution_evidence(case);
        let rows = records
            .into_iter()
            .map(|row| {
                let TelemetryRecord::Operational(row) = row else { panic!() };
                row
            })
            .collect();
        let read = culprit_core::facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let report = culprit_core::analysis::jobs::explain(
            &read,
            culprit_model::engine_access::EngineAccess::admitted(roster.require(&read.engine()).unwrap()),
            &roster,
        )
        .unwrap();
        let text = rendered_jobs(&report, &roster);
        assert!(text.contains(&culprit_model::t!("view.jobs.execution.limit.cause")));
        assert!(text.contains(&culprit_model::t!(
            "view.jobs.execution.limit.placement",
            placed = report.executions.assessment.utc_placed_records,
            unplaced = report.executions.assessment.unplaced_records
        )));
        assert!(!text.contains("private-agent-machine"));
        assert!(!text.contains("sp_start_job"));
    }
}

fn assert_guidance_is_included(text: &str, entry: &culprit_model::SectionEntry) {
    assert!(!entry.investigation.is_empty() && !entry.verification.is_empty());
    for line in entry.investigation.iter().chain(&entry.verification) {
        assert!(text.contains(line.text()));
    }
}

fn rendered_jobs(report: &culprit_core::JobsReport, roster: &culprit_model::Roster) -> String {
    let owner = roster.require(&report.context.target.engine()).unwrap();
    let section = culprit_core::analysis::jobs::retained_section(owner, report).unwrap();
    archived_jobs_section(&section, report)
}
