//! Human output reads the same closed derived fields as JSON; it never promotes a victim or candidate.

use super::*;
use culprit_core::{DerivedCaller, DerivedIncidentQuery, IncidentReadReport};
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
        let engine = culprit_core::telemetry::SessionNativeContext::incident_engine(incident);
        output.push_str("\n\n");
        output.push_str(&t!("incident.cli.victim", victim = preview(&incident.victim_summary)));
        if let Some(caller) = &incident.caller
            && !incident.affected_queries.iter().any(|query| query.caller.as_ref() == Some(caller))
        {
            append_caller(&mut output, engine.as_ref(), Some(caller));
        }
        for query in &incident.affected_queries {
            append_query(&mut output, engine.as_ref(), t!("incident.cli.affected", query = query_text(query)), query);
        }
        for query in &incident.culprit_queries {
            append_query(&mut output, engine.as_ref(), t!("incident.cli.culprit", query = query_text(query)), query);
        }
        if incident.culprit_queries.is_empty() {
            append(&mut output, t!("incident.cli.culprit_unknown"));
        }
        for query in &incident.candidate_queries {
            append_query(&mut output, engine.as_ref(), t!("incident.cli.candidate", query = query_text(query)), query);
        }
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
fn append(output: &mut String, line: String) {
    output.push('\n');
    output.push_str(&line);
}
fn query_text(query: &DerivedIncidentQuery) -> String {
    match &query.sql {
        culprit_model::plan::DefinitionPayload::Available { text, .. } => statement::sql_excerpt(text),
        culprit_model::plan::DefinitionPayload::Unavailable { .. } => statement::sql(Some(&query.sql)),
    }
}

fn append_query(
    output: &mut String,
    engine: Option<&culprit_model::EngineId>,
    label: String,
    query: &DerivedIncidentQuery,
) {
    append(output, label);
    if let Some(scope) = query.identity.as_ref().and_then(culprit_core::DerivedQueryIdentity::shared_scope_label) {
        append(output, preview(&scope));
    }
    if let Some(role) = &query.causal_role {
        append(output, t!("incident.cli.causal_role", explanation = preview(&role.explanation.message().render())));
    }
    append_caller(output, engine, query.caller.as_ref());
}
fn append_caller(output: &mut String, engine: Option<&culprit_model::EngineId>, caller: Option<&DerivedCaller>) {
    let Some(caller) = caller else {
        append(output, t!("incident.cli.caller_unavailable"));
        return;
    };
    append(output, request_labels::client(caller.client.as_ref()));
    if let Some(step) =
        engine.and_then(|engine| culprit_core::telemetry::SessionNativeContext::reported_agent_step(engine, caller))
    {
        append(
            output,
            t!("incident.cli.caller_agent_step", job = preview(&step.job_id), step = preview(&step.step_id)),
        );
    }
    let session = caller.session_context.as_deref();
    append(
        output,
        t!(
            "incident.cli.caller_session",
            library = request_labels::optional(session.and_then(|session| session.client_library.as_deref())),
            process = request_labels::optional(session.and_then(|session| session.client_process_id.as_deref()))
        ),
    );
}
fn preview(text: &str) -> String {
    culprit_model::format::escaped_preview(text, OBSERVATION_DETAIL_CHARS).text
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        ActivityKey, CaptureIdentity, NativeActivityIdentity,
        identity::SharedResourceKind,
        plan::{ActivityClient, DefinitionPayload, PayloadUnavailable, digest},
        t,
    };
    use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, batch_id};

    use super::*;
    #[test]
    fn shared_member_query_labels_are_bounded_escaped_and_never_replaced_by_an_incident_database() {
        let mut query = DerivedIncidentQuery {
            causal_role: None,
            identity: Some(culprit_core::DerivedQueryIdentity::SharedActivity {
                member_id: digest(b"native-instance"),
                member_kind: SharedResourceKind::Instance,
                actor: ActivityKey {
                    session: NativeActivityIdentity { id: "42".into(), generation: "native-login".into() },
                    request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
                    transaction: None,
                },
                statement: None,
                database: Some(format!("foreign\n\u{1b}[31m{}", "x".repeat(2000))),
            }),
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            caller: None,
            evidence: vec![],
        };
        let mut output = String::new();
        append_query(&mut output, Some(&culprit_portable_roster::engine_ids::MSSQL), "query".into(), &query);
        assert!(output.contains("foreign"));
        assert!(!output.contains('\u{1b}'));
        assert!(output.len() < 1400);
        let Some(culprit_core::DerivedQueryIdentity::SharedActivity { database, .. }) = &mut query.identity else {
            panic!()
        };
        *database = None;
        let mut output = String::new();
        append_query(&mut output, Some(&culprit_portable_roster::engine_ids::MSSQL), "query".into(), &query);
        assert!(output.contains(&t!("view.synthesis.shared_database_unknown")));
    }

    #[test]
    fn sql_agent_tsql_step_caller_renders_qualified_step_label_only_when_reported_by_mssql() {
        use culprit_core::DerivedIncident;
        use culprit_model::derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext};
        use culprit_postgres_knowledge::family::activity_point::BackendSample;
        use culprit_protocol::{
            CollectedEvidenceMetrics, IncidentDatabaseSelector, activity::ActivitySessionContext,
            reports::incident_history_report::IncidentHistoryReport,
        };

        let actor = ActivityKey {
            session: NativeActivityIdentity { id: "55".into(), generation: "native-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
            transaction: None,
        };
        let evidence = DiagnosticEvidenceRef {
            capture: CaptureIdentity { observation_id: "obs-1".into(), revision: None },
            manifest_sha256: digest(b"manifest"),
            source_scope_id: digest(b"scope"),
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(actor.clone()),
            batch_id: batch_id("obs-1", TelemetryStream::ActivityObservations).unwrap(),
            record_id: digest(b"record"),
            payload_sha256: digest(b"payload"),
            representation_version: 1,
            row_ordinal: 0,
        };
        let mut query = DerivedIncidentQuery {
            causal_role: None,
            identity: Some(culprit_core::DerivedQueryIdentity::Activity { actor, statement: None }),
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            caller: Some(DerivedCaller {
                client: Some(ActivityClient {
                    application: Some(
                        "SQLAgent - TSQL JobStep (Job 0x13121110212031304041505152535455, Step 3)".into(),
                    ),
                    user: Some("sa".into()),
                    host: None,
                }),
                session_context: None,
                evidence: evidence.clone(),
            }),
            evidence: vec![evidence.clone()],
        };
        let mut output = String::new();
        append_query(&mut output, Some(&culprit_portable_roster::engine_ids::MSSQL), "culprit".into(), &query);
        assert!(output.contains("10111213-2021-3031-4041-505152535455"), "{output}");
        assert!(output.contains("step 3"), "{output}");

        for foreign in [
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
            culprit_portable_roster::engine_ids::SQLITE,
        ] {
            let mut foreign_output = String::new();
            append_query(&mut foreign_output, Some(&foreign), "culprit".into(), &query);
            assert!(
                !foreign_output.contains("10111213-2021-3031-4041-505152535455"),
                "non-MSSQL report must not attribute SQL Agent step: {foreign_output}"
            );
            assert!(
                culprit_core::telemetry::SessionNativeContext::reported_agent_step(
                    &foreign,
                    query.caller.as_ref().unwrap(),
                )
                .is_none()
            );
        }

        // Full IncidentReadReport check: non-MSSQL or unattributed reports never render an SQL Agent step.
        let samples: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../fixtures/incident-history.sample.json")).unwrap();
        let history: IncidentHistoryReport = serde_json::from_value(samples["ongoing"].clone()).unwrap();
        let messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages =
            serde_json::from_str(include_str!("../../../../../fixtures/incident-history.sample.messages.json"))
                .unwrap();
        let mut entry = history.entries[0].clone();
        entry.followup_recipe = Some("postgres.blocking".into());
        let mut incident = DerivedIncident {
            analysis_id: digest(b"incident-agent-step-test"),
            database: Some(IncidentDatabaseSelector::from_key(&digest(b"route")).unwrap()),
            display: DerivedDisplayContext { connection_alias: "alias".into(), environment: None, database_name: None },
            entry,
            original_interval: None,
            revision_reference: evidence,
            victim_summary: messages.victim_summary.render(),
            affected_queries: vec![],
            culprit_queries: vec![query.clone()],
            candidate_queries: vec![],
            attribution_status: DerivedAttributionStatus::Established,
            mechanism: None,
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            caller: None,
            messages,
        };
        let mut report = IncidentReadReport {
            database: incident.database.clone().unwrap(),
            from: "2020-01-01T12:00:00Z".into(),
            until: "2020-01-01T12:10:00Z".into(),
            recorded_before: "2020-01-01T13:00:00Z".into(),
            discovery_complete: true,
            incidents: vec![incident.clone()],
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![],
            archive_work: CollectedEvidenceMetrics {
                selected_rows: 0,
                queries: 0,
                pages: 0,
                returned_rows: 0,
                response_bytes: 0,
                proof_bytes: 0,
                recovery_objects: 0,
                recovery_bytes: 0,
            },
            candidate_rows: 0,
        };
        let pg_rendered = incidents(&report);
        assert!(
            !pg_rendered.contains("10111213-2021-3031-4041-505152535455"),
            "PostgreSQL incident report must not attribute SQL Agent step: {pg_rendered}"
        );

        // Even if followup_recipe is MSSQL, a Postgres BackendSample on the caller rejects MSSQL attribution.
        incident.entry.followup_recipe = Some("mssql.blocking".into());
        let mssql_rendered = incidents(&IncidentReadReport { incidents: vec![incident.clone()], ..report.clone() });
        assert!(mssql_rendered.contains("10111213-2021-3031-4041-505152535455"), "{mssql_rendered}");

        incident.culprit_queries[0].caller.as_mut().unwrap().session_context = Some(Box::new(ActivitySessionContext {
            lifecycle: BackendSample::lifecycle(false),
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: Some(Box::new(culprit_core::telemetry::SessionNativeContext::Postgres(BackendSample {
                database_oid: Some("1".into()),
                database_name: Some("shop".into()),
                backend_type: Some("client backend".into()),
            }))),
        }));
        report.incidents = vec![incident];
        let mismatched_rendered = incidents(&report);
        assert!(!mismatched_rendered.contains("10111213-2021-3031-4041-505152535455"), "{mismatched_rendered}");

        query.caller.as_mut().unwrap().client.as_mut().unwrap().application = Some("app-worker".into());
        let mut ordinary = String::new();
        append_query(&mut ordinary, Some(&culprit_portable_roster::engine_ids::MSSQL), "culprit".into(), &query);
        assert!(!ordinary.contains("10111213-2021-3031-4041-505152535455"));
    }
}
