//! Human output reads the same closed derived fields as JSON; it never promotes a victim or candidate.

use super::*;
use culprit_checks::{blocking::code_note, case::words};
use culprit_core::{DerivedIncident, IncidentReadReport};
use culprit_model::{EngineId, i18n::Message, plan::DefinitionPayload, t};
use culprit_protocol::derived_diagnosis::participants::{DerivedParticipant, DerivedStatement};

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
        output.push_str(&t!("incident.cli.victim", victim = preview(&incident.victim_summary)));
        append_case(&mut output, incident);
        append(
            &mut output,
            match &incident.mechanism {
                Some(mechanism) => t!("incident.cli.mechanism", mechanism = preview(mechanism)),
                None => t!("incident.cli.mechanism_unknown"),
            },
        );
        append(&mut output, t!("incident.cli.action", action = preview(&incident.developer_action)));
        append(&mut output, t!("incident.cli.verification", verification = preview(&incident.verification)));
    }
    if !report.discovery_complete {
        append(&mut output, t!("evidence.cli.read_incomplete"));
    }
    output.push('\n');
    output
}

/// Who took part with what, who waited for whom, and what else is responsible.
fn append_case(output: &mut String, incident: &DerivedIncident) {
    let case = &incident.participants;
    append(output, sentences(&[words::status(incident.attribution_status)]));
    for part in &case.parts {
        append(output, sentences(&words::responsible_part(part, case)));
    }
    for participant in &case.entries {
        append_participant(output, &incident.engine, participant);
    }
    for edge in &case.edges {
        append(output, sentences(&words::wait(edge, case)));
    }
    for wait in &case.shared_waits {
        append(output, sentences(&[words::shared_wait(wait)]));
    }
}

fn append_participant(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let who = [words::who(participant)];
    let part = words::part_in_case(participant);
    append(output, t!("incident.cli.participant", who = sentences(&who), part = sentences(&part)));
    append_client(output, engine, participant);
    for seen in &participant.sightings {
        append_detail(output, sentences(&words::sighting(seen)));
    }
    for known in &participant.statements {
        append_detail(output, sentences(&words::statement(known)));
        append_statement(output, known.statement());
    }
    for narrowing in &participant.narrowed {
        append_detail(output, sentences(&[words::narrowed(narrowing)]));
        for statement in &narrowing.statements {
            append_statement(output, statement);
        }
    }
    if let Some(reason) = &participant.unproven {
        append_detail(output, sentences(&[words::unproven(reason)]));
    }
}

fn append_client(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let (library, process) = (participant.client_library.as_deref(), participant.client_process_id.as_deref());
    if participant.client.is_none() && library.is_none() && process.is_none() {
        append_detail(output, t!("incident.cli.caller_unavailable"));
        return;
    }
    append_detail(output, request_labels::client(participant.client.as_ref()));
    let step = |client| culprit_core::telemetry::SessionNativeContext::reported_agent_step(engine, client);
    if let Some(step) = participant.client.as_ref().and_then(step) {
        append_detail(
            output,
            t!("incident.cli.caller_agent_step", job = preview(&step.job_id), step = preview(&step.step_id)),
        );
    }
    append_detail(
        output,
        t!(
            "incident.cli.caller_session",
            library = request_labels::optional(library),
            process = request_labels::optional(process)
        ),
    );
}

fn append_statement(output: &mut String, known: &DerivedStatement) {
    if let Some(found) = &known.history {
        append_detail(output, sentences(&words::in_history(found)));
    }
    match &known.code {
        // The label says that the text isn't one statement.
        Some(code) if !known.sql.is_available() => {
            append_detail(output, preview(&code_note(code).render()));
            if let Some(batch) = code.batch() {
                append_sql(output, batch);
            }
        }
        _ => append_sql(output, &known.sql),
    }
}

/// The stored text has no values any more. A long one is cut at its end and not left out, because it is what a reader
/// looks for.
fn append_sql(output: &mut String, sql: &DefinitionPayload) {
    let shown = match sql {
        DefinitionPayload::Available { text, .. } => {
            let text = format::text_excerpt(&format::terminal_text(text), OBSERVATION_DETAIL_CHARS);
            t!("evidence.cli.page_holders.sql", sql = text)
        }
        DefinitionPayload::Unavailable { .. } => statement::sql(Some(sql)),
    };
    append_detail(output, shown);
}

fn append(output: &mut String, line: String) {
    output.push('\n');
    output.push_str(&line);
}

/// A line about the participant above it.
fn append_detail(output: &mut String, line: String) {
    output.push_str("\n  ");
    output.push_str(&line);
}

fn sentences(messages: &[Message]) -> String {
    messages.iter().map(|message| preview(&message.render())).collect::<Vec<_>>().join(" ")
}

fn preview(text: &str) -> String {
    culprit_model::format::escaped_preview(text, OBSERVATION_DETAIL_CHARS).text
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        ActivityKey, CaptureIdentity, NativeActivityIdentity, NativeIdentity,
        derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext, DerivedParticipantRole as Role},
        identity::SharedResourceKind,
        plan::{ActivityClient, DefinitionPayload, digest},
        t,
        wait_resources::{ObservedWaitResource, WaitResourceKind},
    };
    use culprit_portable_roster::engine_ids;
    use culprit_protocol::{
        DiagnosticEvidenceRef, IncidentDatabaseSelector, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream,
        batch_id,
        derived_diagnosis::participants::{
            DerivedActor, DerivedParticipantStatement, DerivedSighting, DerivedSightingWait, DerivedStatement,
        },
        reports::incident_history_report::IncidentHistoryReport,
    };

    use super::*;

    fn actor(id: &str) -> ActivityKey {
        ActivityKey {
            session: NativeActivityIdentity { id: id.into(), generation: "native-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
            transaction: None,
        }
    }

    fn evidence(session: &str) -> DiagnosticEvidenceRef {
        DiagnosticEvidenceRef {
            capture: CaptureIdentity { observation_id: "obs-1".into(), revision: None },
            manifest_sha256: digest(b"manifest"),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(actor(session)),
            batch_id: batch_id("obs-1", TelemetryStream::ActivityObservations).unwrap(),
            record_id: digest(b"record"),
            payload_sha256: digest(b"payload"),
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

    fn holder(application: &str) -> DerivedParticipant {
        DerivedParticipant::new(Some(DerivedActor::Activity(actor("55"))), [Role::Holder])
            .reported_by(Some(client(application)), evidence("55"))
    }

    fn lines(engine: &EngineId, participant: &DerivedParticipant) -> String {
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
        let case = case.judge();
        let incident = DerivedIncident {
            analysis_id: digest(b"incident-agent-step-test"),
            engine,
            database: Some(IncidentDatabaseSelector::from_key(&digest(b"route")).unwrap()),
            display: DerivedDisplayContext { connection_alias: "alias".into(), environment: None, database_name: None },
            entry: history.entries[0].clone(),
            original_interval: None,
            revision_reference: evidence("55"),
            victim_summary: messages.victim_summary.render(),
            participants: case.participants,
            attribution_status: case.status,
            mechanism: None,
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
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![],
            archive_work: Default::default(),
            candidate_rows: 0,
        }
    }

    /// Nothing is known of what it runs. Who it is and what it waited for is still the answer.
    #[test]
    fn a_session_without_sql_is_shown_with_its_client_and_what_it_waited_for() {
        let mut waiter = DerivedParticipant::new(Some(DerivedActor::Activity(actor("61"))), [Role::Affected])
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
            wait: Some(DerivedSightingWait {
                wait_type: Some("PAGELATCH_EX".into()),
                resources: vec![ObservedWaitResource {
                    kind: WaitResourceKind::MemoryPage,
                    native: NativeIdentity { id: "2:1:128".into(), qualifiers: Default::default() },
                }],
                elapsed_ms: Some(culprit_model::Counter::new(4_200)),
            }),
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

    #[test]
    fn a_session_that_was_read_on_the_whole_server_says_so_and_its_names_are_escaped() {
        let shared = DerivedActor::Shared {
            member_id: digest(b"native-instance"),
            member_kind: SharedResourceKind::Instance,
            key: actor("42"),
        };
        let other = DerivedParticipant::new(Some(shared), [Role::Contributor])
            .reported_by(Some(client(&format!("foreign\n\u{1b}[31m{}", "x".repeat(2000)))), evidence("42"));
        let text = lines(&engine_ids::MSSQL, &other);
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
            lines(&engine_ids::MSSQL, &holder)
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
        assert!(!lines(&engine_ids::MSSQL, &holder("app-worker")).contains(JOB));
    }
}
