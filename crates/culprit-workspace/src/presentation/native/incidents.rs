//! Human output reads the same closed derived fields as JSON; it never promotes a victim or candidate.

use super::{
    cases::{append, append_case, lines, preview},
    *,
};
use culprit_core::IncidentReadReport;
use culprit_model::t;

pub fn incidents(report: &IncidentReadReport) -> String {
    let mut output = incident_history(&report.history);
    output.push('\n');
    output.push_str(&t!(
        "incident.cli.scope",
        from = preview(&report.from),
        until = preview(&report.until),
        cutoff = preview(&report.recorded_before)
    ));
    for analysis in &report.analyses {
        for limitation in analysis.description.limitations() {
            append(&mut output, preview(&limitation));
        }
    }
    if report.analyses.iter().any(|analysis| !analysis.description.input_read_complete) {
        append(&mut output, t!("incident.cli.inputs_partial"));
    }
    append(&mut output, t!("incident.cli.caller_qualification"));
    for incident in &report.incidents {
        output.push_str("\n\n");
        if let Some(headline) = &incident.case.headline {
            output.push_str(&preview(headline));
            output.push('\n');
        }
        output.push_str(&t!("incident.cli.victim", victim = preview(&incident.victim_summary)));
        if let Some(interpretation) = report.interpretation(&incident.analysis_id, &incident.entry.revision_id) {
            append(&mut output, preview(&interpretation.explanation));
        }
        append_case(&mut output, &incident.engine, &incident.case);
        if incident.case.claims.is_empty() {
            append(&mut output, t!("incident.cli.mechanism_unknown"));
        }
        append(&mut output, t!("incident.cli.action", action = lines(&incident.developer_action)));
        append(&mut output, t!("incident.cli.verification", verification = lines(&incident.verification)));
    }
    for gap in &report.gaps {
        if let Some(explanation) = gap.explanation() {
            append(&mut output, explanation);
        }
    }
    if !report.discovery_complete {
        append(&mut output, t!("evidence.cli.read_incomplete"));
    }
    output.push('\n');
    output
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        ActivityKey, CaptureIdentity, LocalizedText, NativeActivityIdentity, NativeIdentity,
        derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext, DerivedParticipantRole as Role},
        i18n::Message,
        identity::{CaptureRevision, SharedResourceKind},
        plan::{ActivityClient, DefinitionPayload, digest},
        t,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{
        DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream,
        batch_id,
        derived_diagnosis::{
            DerivedCase, DerivedMachines,
            participants::{
                DerivedActor, DerivedParticipantStatement, DerivedSighting, DerivedSightingWait, DerivedStatement,
            },
        },
        reports::incident_history_report::IncidentHistoryReport,
    };

    use super::{super::cases::append_participant, *};
    use culprit_checks::case::words;
    use culprit_core::DerivedIncident;
    use culprit_model::EngineId;
    use culprit_protocol::derived_diagnosis::participants::{DerivedParticipant, DerivedWhen};

    fn actor(id: &str) -> ActivityKey {
        ActivityKey {
            session: NativeActivityIdentity { id: id.into(), generation: "native-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
            transaction: None,
        }
    }

    fn evidence(session: &str) -> DiagnosticEvidenceRef {
        DiagnosticEvidenceRef {
            origin: Default::default(),
            capture: CaptureIdentity {
                observation_id: "obs-1".into(),
                revision: Some(CaptureRevision {
                    outbox_id: "outbox-1".into(),
                    owner_epoch: "1".into(),
                    sequence: "1".into(),
                }),
            },
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(actor(session)),
            batch_id: batch_id("obs-1", TelemetryStream::ActivityObservations).unwrap(),
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        }
    }

    fn client(application: &str) -> ActivityClient {
        ActivityClient {
            application: Some(application.into()),
            user: Some("orders_job".into()),
            host: Some("worker-7".into()),
        }
    }

    fn at_noon(actor: DerivedActor, role: Role) -> DerivedParticipant {
        DerivedParticipant::new(Some(actor), DerivedWhen::look("2020-01-01T12:01:00Z"), [role])
    }

    fn holder(application: &str) -> DerivedParticipant {
        at_noon(DerivedActor::Activity(actor("55")), Role::Holder)
            .reported_by(Some(client(application)), evidence("55"))
    }

    fn written(engine: &EngineId, participant: &DerivedParticipant) -> String {
        let mut output = String::new();
        append_participant(&mut output, engine, participant);
        output
    }

    fn report_of(engine: EngineId, participant: DerivedParticipant) -> IncidentReadReport {
        let samples: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../fixtures/incident-history.sample.json")).unwrap();
        let history: IncidentHistoryReport = serde_json::from_value(samples["ongoing"].clone()).unwrap();
        let messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages =
            serde_json::from_str(include_str!("../../../../../fixtures/incident-history.sample.messages.json"))
                .unwrap();
        let mut case = culprit_checks::case::Case::default();
        case.add(participant).unwrap();
        let case = case.judge(culprit_checks::case::who::LOCK_HOLDER);
        let incident = DerivedIncident {
            analysis_id: digest(b"incident-agent-step-test"),
            engine,
            database: Some(IncidentDatabaseSelector::from_key(&digest(b"route")).unwrap()),
            display: DerivedDisplayContext { connection_alias: "alias".into(), environment: None, database_name: None },
            entry: history.entries[0].clone(),
            original_interval: None,
            trouble: None,
            revision_reference: evidence("55"),
            victim_summary: messages.victim_summary.render(),
            earlier: None,
            case: DerivedCase::new(case.verdict, Vec::new(), case.participants),
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            messages,
        };
        IncidentReadReport {
            database: incident.database.clone().unwrap(),
            from: "2020-01-01T12:00:00Z".into(),
            until: "2020-01-01T12:10:00Z".into(),
            recorded_before: "2020-01-01T13:00:00Z".into(),
            discovery_complete: true,
            incidents: vec![incident],
            interpretations: vec![],
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![],
            archive_work: Default::default(),
            candidate_rows: 0,
        }
    }

    #[test]
    fn advice_in_paragraphs_keeps_them_and_nothing_in_it_steers_the_terminal() {
        let mut report = report_of(engine_ids::MSSQL, holder("nightly-import"));
        report.incidents[0].developer_action = "End the transaction.\n\nThen look at the\u{1b}[2J job.".into();
        report.incidents[0].verification = "Look again.\n\nNobody waits.".into();
        let printed = incidents(&report);
        assert!(printed.contains("End the transaction.\n\nThen look at the\\u{1b}[2J job."), "{printed}");
        assert!(printed.contains("Look again.\n\nNobody waits."), "{printed}");
    }

    /// Nothing is known of what it runs. Who it is and what it waited for is still the answer.
    #[test]
    fn a_session_without_sql_is_shown_with_its_client_and_what_it_waited_for() {
        let mut waiter = at_noon(DerivedActor::Activity(actor("61")), Role::Affected)
            .reported_by(Some(client("nightly-import")), evidence("61"));
        waiter.sightings.push(DerivedSighting {
            observed_at: "2020-01-01T12:01:00Z".into(),
            waited: Some(true),
            state: Some(culprit_model::derived_diagnosis::DerivedSessionState::Waiting),
            native_state: None,
            command: None,
            database: Some("shop".into()),
            elapsed_ms: None,
            last_request_started_ms: None,
            last_request_ended_ms: None,
            logged_in_ms: None,
            reserved_memory_bytes: None,
            held: None,
            wait: Some(DerivedSightingWait {
                wait_type: Some("PAGELATCH_EX".into()),
                resources: vec![ObservedWaitResource {
                    kind: WaitResourceKind::MemoryPage,
                    native: NativeIdentity::new("2:1:128"),
                }],
                elapsed_ms: Some(culprit_model::Counter::new(4_200)),
            }),
            waiters: None,
            transaction: None,
            evidence: evidence("61"),
        });
        let text = incidents(&report_of(engine_ids::MSSQL, waiter));
        for shown in
            ["Session 61", "nightly-import", "orders_job", "worker-7", "shop", "PAGELATCH_EX", "2:1:128", "4.2"]
        {
            assert!(text.contains(shown), "{shown} is missing in {text}");
        }
        assert!(text.contains(&t!("view.case.role.affected")), "{text}");
        assert!(text.contains(&words::status(DerivedAttributionStatus::Unestablished).render()), "{text}");
    }

    /// The log of a server has one run with who asked for it, and no session. What is measured over many runs names nobody.
    #[test]
    fn a_recorded_run_names_its_client_and_a_measured_statement_names_nobody() {
        let measured = DerivedParticipant::new(None, DerivedWhen::look("2020-01-01T12:01:00Z"), [Role::Affected]);
        let recorded = measured.clone().reported_by(Some(client("nightly-import")), evidence("55"));
        let [measured, recorded] = [measured, recorded].map(|one| written(&engine_ids::CLICKHOUSE, &one));
        assert!(measured.contains(&t!("view.case.who.measured")) && measured.lines().count() == 2, "{measured}");
        for shown in [&*t!("view.case.who.recorded_run"), "nightly-import", "orders_job", "worker-7"] {
            assert!(recorded.contains(shown), "{shown} is missing in {recorded}");
        }
        assert!(!recorded.contains(&t!("evidence.cli.page_holders.not_recorded")), "{recorded}");
    }

    #[test]
    fn what_the_machines_had_left_is_shown_and_never_passes_for_the_cause() {
        let mut report = report_of(engine_ids::YUGABYTE, holder("shop"));
        let said = LocalizedText::from(Message::from("At noon, node n1 had 1.0 GB left."));
        report.incidents[0].case.machines = Some(DerivedMachines { read: None, said: vec![said] });
        let text = incidents(&report);
        assert!(text.contains("At noon, node n1 had 1.0 GB left."), "{text}");
        assert!(text.contains(&t!("incident.cli.mechanism_unknown")), "{text}");
    }

    #[test]
    fn a_session_that_was_read_on_the_whole_server_says_so_and_its_names_are_escaped() {
        let shared = DerivedActor::Shared {
            member_id: digest(b"native-instance"),
            member_kind: SharedResourceKind::Instance,
            key: actor("42"),
        };
        let other = at_noon(shared, Role::Contributor)
            .reported_by(Some(client(&format!("foreign\n\u{1b}[31m{}", "x".repeat(2000)))), evidence("42"));
        let text = written(&engine_ids::MSSQL, &other);
        assert!(text.contains(&t!("view.case.who.shared", id = "42")), "{text}");
        assert!(text.contains("foreign"));
        assert!(!text.contains('\u{1b}'));
        assert!(text.len() < 1400);
    }

    #[test]
    fn a_long_statement_is_cut_at_its_end_and_not_left_out() {
        let sql = |text: &str| {
            let text = DefinitionPayload::from_redacted_text(text.into());
            let mut holder = holder("orders");
            let statement = DerivedStatement::new(text);
            holder.statements.push(DerivedParticipantStatement::Current { statement });
            written(&engine_ids::MSSQL, &holder)
        };
        let columns = "customer_id, ".repeat(200);
        let long = sql(&format!("SELECT {columns} last_column FROM orders"));
        assert!(long.contains("SELECT customer_id, customer_id"), "{long}");
        assert!(!long.contains("last_column"));
        let short = sql("SELECT total\n\u{1b}[31mFROM orders");
        assert!(short.contains("SELECT total\n") && short.contains("FROM orders"), "{short}");
        assert!(!short.contains('\u{1b}'));
        assert!(short.contains(&t!("view.case.statement.current")));
    }

    #[test]
    fn the_step_of_a_sql_agent_job_is_shown_only_for_a_sql_server() {
        const JOB: &str = "10111213-2021-3031-4041-505152535455";
        let application = "SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 3)";
        let text = incidents(&report_of(engine_ids::MSSQL, holder(application)));
        assert!(text.contains(JOB) && text.contains("step 3"), "{text}");
        for foreign in [engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::SQLITE] {
            let text = incidents(&report_of(foreign, holder(application)));
            assert!(!text.contains(JOB), "{text}");
        }
        assert!(!written(&engine_ids::MSSQL, &holder("app-worker")).contains(JOB));
    }
}
