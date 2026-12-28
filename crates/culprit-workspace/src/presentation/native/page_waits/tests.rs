use super::*;
use crate::capture_fixtures::MssqlFact;
use crate::capture_fixtures::page_writers::PageWriterCase;
use crate::capture_fixtures::page_writers::page_writer_evidence;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::{
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    request_code::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    t,
};
use culprit_mssql::presentation::{
    PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport,
};
use culprit_mssql_portable::reports::page_waits::PageWaitTaskReference;

fn page_waits(report: &PageWaitReport) -> String {
    culprit_mssql::presentation::page_waits(report, culprit_checks::blocking::code_note)
}

fn report(sql: DefinitionPayload) -> PageWaitReport {
    let (source, _) = page_writer_evidence(PageWriterCase::TargetWriter);
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(culprit_core::facts::EngineFact::Mssql(MssqlFact::PageWaitWritersScope { focus, .. })),
        ..
    } = source.observation
    else {
        panic!()
    };
    let original = focus.waiter.participant();
    PageWaitReport {
        source_state: Some(SourceState::Empty),
        source_reason: None,
        title: culprit_model::i18n::ReportText::display_only("Page waits"),
        summary: "No current target rows were returned.".into(),
        recorded_incident: Some(PageWaitRecordedIncident {
            original: original.parent.clone(),
            observed_at: original.original_observed_at.clone(),
            request: original.original.key.clone(),
            resource: focus.waiter.resource.clone(),
            sql,
            code: None,
            client: Some(ActivityClient {
                application: Some("recorded-application".into()),
                user: Some("recorded-login".into()),
                host: None,
            }),
        }),
        limitations: vec![ReportText::display_only("Current ownership needs independent evidence.")],
        entries: vec![],
    }
}

fn task_report(sql: DefinitionPayload) -> PageWaitReport {
    let mut report = report(sql);
    let original = report.recorded_incident.take().unwrap();
    report.source_state = Some(SourceState::Collected);
    report.summary = "One retained task wait; earlier statement context is separate.".into();
    report.entries.push(PageWaitExplanation {
        observation_key: "private-later-task-reference".into(),
        request_key: original.request.clone(),
        task: Some(PageWaitTaskReference { task_address: "0000000000000001".into(), execution_context_id: 1 }),
        resource: culprit_model::wait_resources::ObservedWaitResource {
            kind: culprit_model::wait_resources::WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("5:1:84"),
        },
        recorded_request: Some(PageWaitRecordedRequest {
            original: original.original,
            observed_at: original.observed_at,
            request: original.request,
            sql: original.sql,
            code: original.code,
            client: original.client,
        }),
        blocking: culprit_mssql_portable::reports::page_waits::PageWaitBlockingParticipation::unavailable(),
        title: "Observed task wait".into(),
        explanation: ReportText::display_only("The task waited on its later resource."),
        investigation: ReportText::display_only("Keep earlier context distinct."),
        verify: ReportText::display_only("Compare native observations."),
    });
    report
}

#[test]
fn an_empty_current_capture_keeps_recorded_sql_client_and_time_without_native_proof_details() {
    let report = report(DefinitionPayload::sql_with_grammar(
        "SELECT * FROM dbo.recorded_waiter WHERE id = 8765",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let incident = report.recorded_incident.as_ref().unwrap();
    let output = page_waits(&report);
    assert!(output.contains(&t!("view.page_waits.recorded.title")));
    assert!(output.contains(&incident.observed_at));
    assert!(output.contains("dbo.recorded_waiter"));
    assert!(output.contains("recorded-application") && output.contains("recorded-login"));
    assert!(output.contains(&t!("view.page_waits.recorded.qualification")));
    assert!(!output.contains("8765"));
    assert!(!output.contains(incident.original.manifest_sha256.as_str()));
    assert!(!output.contains(incident.original.record_id.as_str()));
    assert!(report.entries.is_empty());
}

#[test]
fn every_recorded_sql_unavailability_stays_explicit_without_a_fallback_statement() {
    for reason in [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::SourceUnavailable,
    ] {
        let payload = DefinitionPayload::Unavailable { reason };
        let expected = statement::sql(Some(&payload));
        let output = page_waits(&report(payload));
        assert!(output.contains(&expected));
        assert!(!output.contains("dbo.recorded_waiter"));
    }
}

/// What a request ran while the server named none of its statements is said, never presented as a statement.
#[test]
fn a_recorded_request_without_a_statement_shows_its_batch_or_its_procedure() {
    let missing = || DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    let batch = DefinitionPayload::from_redacted_text("UPDATE dbo.batch_canary SET total = ?".into());
    let procedure = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
    for (content, shown, hidden) in [
        (CodeContent::Batch { text: batch }, "dbo.batch_canary", "dbo.close_day"),
        (procedure, "dbo.close_day", "dbo.batch_canary"),
    ] {
        let identity = CodeIdentity::new(NativeIdentity::new("handle-canary"));
        let code = RequestCode { identity, content, phase: CodePhase::Compiling };
        let mut incident = report(missing());
        incident.recorded_incident.as_mut().unwrap().code = Some(code.clone());
        let mut task = task_report(missing());
        task.entries[0].recorded_request.as_mut().unwrap().code = Some(code.clone());
        for output in [page_waits(&incident), page_waits(&task)] {
            assert!(output.contains(shown) && !output.contains(hidden), "{output}");
            assert!(output.contains(&t!("view.request_code.compiling")), "{output}");
            assert!(!output.contains(&statement::sql(Some(&missing()))), "{output}");
            assert!(!output.contains("handle-canary"), "{output}");
        }
    }
}

#[test]
fn a_recorded_statement_shows_its_text_and_the_procedure_around_it() {
    let statement = || DefinitionPayload::from_redacted_text("UPDATE dbo.days SET closed = ?".into());
    let identity = CodeIdentity::new(NativeIdentity::new("handle-canary"));
    let content = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
    let code = RequestCode { identity, content, phase: CodePhase::Running };
    let mut incident = report(statement());
    incident.recorded_incident.as_mut().unwrap().code = Some(code);
    let output = page_waits(&incident);
    assert!(output.contains("dbo.close_day") && output.contains(&statement::sql(Some(&statement()))), "{output}");
    assert!(!output.contains(&t!("view.request_code.unknown")), "{output}");
}

#[test]
fn absent_authenticated_originals_do_not_create_recorded_context_or_sql() {
    let mut report = report(DefinitionPayload::sql_with_grammar(
        "SELECT * FROM dbo.recorded_waiter",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    report.recorded_incident = None;
    let output = page_waits(&report);
    assert!(!output.contains(&t!("view.page_waits.recorded.title")));
    assert!(!output.contains("dbo.recorded_waiter") && !output.contains("recorded-application"));
    assert!(output.contains(&report.summary));
}

#[test]
fn recorded_excerpt_and_client_values_are_bounded_and_terminal_control_text_is_escaped() {
    let mut report = report(DefinitionPayload::sql_with_grammar(
        &format!("SELECT {}[最終列] FROM dbo.hidden_tail", "[列], ".repeat(200)),
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    report.recorded_incident.as_mut().unwrap().client.as_mut().unwrap().application =
        Some(format!("label\n\x1b[31m{}", "x".repeat(500)).into());
    let output = page_waits(&report);
    assert!(output.contains(culprit_model::REDACTED_PLACEHOLDER));
    assert!(!output.contains("dbo.hidden_tail"));
    assert!(output.contains("label\\n\\u{1b}[31m"));
    assert!(!output.contains('\x1b'));
    assert!(!output.contains(&"x".repeat(101)));
    assert!(output.contains('…'));
}

#[test]
fn task_sql_uses_its_earlier_context_without_borrowing_a_resource_or_exposing_private_receipts() {
    let report = task_report(DefinitionPayload::sql_with_grammar(
        "SELECT earlier_marker FROM dbo.orders WHERE customer = 8821",
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let context = report.entries[0].recorded_request.as_ref().unwrap();
    let output = page_waits(&report);
    assert!(output.contains(&t!("view.page_waits.recorded_request.title")));
    assert!(output.contains(&t!("view.page_waits.recorded_request.qualification")));
    assert!(output.contains(&context.observed_at));
    assert!(output.contains("earlier_marker") && output.contains("recorded-application"));
    assert!(output.contains("5:1:84"));
    assert!(!output.contains("5:1:42"));
    assert!(!output.contains(&t!("view.page_waits.recorded.title")));
    assert!(!output.contains("8821"));
    assert!(!output.contains(context.original.manifest_sha256.as_str()));
    assert!(!output.contains(context.original.record_id.as_str()));
    assert!(!output.contains("private-later-task-reference"));
}

#[test]
fn earlier_task_unavailability_is_preserved_without_a_fallback_statement() {
    for reason in [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::RedactionFailed,
        PayloadUnavailable::NotCollected,
        PayloadUnavailable::SourceUnavailable,
    ] {
        let payload = DefinitionPayload::Unavailable { reason };
        let expected = statement::sql(Some(&payload));
        let output = page_waits(&task_report(payload));
        assert!(output.contains(&expected));
        assert!(output.contains(&t!("view.page_waits.recorded_request.qualification")));
        assert!(!output.contains("earlier_marker"));
    }
}

#[test]
fn task_request_output_preserves_common_count_and_unicode_detail_limits() {
    let mut report = task_report(DefinitionPayload::sql_with_grammar(
        &format!("SELECT {}[最終列] FROM hidden_sql_tail", "[列], ".repeat(200)),
        culprit_portable_roster::builtin_roster()
            .require(&culprit_portable_roster::engine_ids::MSSQL)
            .unwrap()
            .grammar(),
    ));
    let mut entry = report.entries.remove(0);
    let request = entry.recorded_request.as_mut().unwrap();
    request.client.as_mut().unwrap().application = Some(format!("label\n\x1b[31m{}", "x".repeat(1000)).into());
    for index in 0..8 {
        let mut row = entry.clone();
        row.title = format!("task-{index}");
        report.entries.push(row);
    }
    let output = page_waits(&report);
    assert_eq!(
        output.lines().filter(|line| line.starts_with("• ")).count(),
        crate::presentation::text::BRIEF_FINDING_LIMIT
    );
    assert!(!output.contains("task-3") && !output.contains("hidden_sql_tail"));
    assert!(!output.contains('\x1b'));
    assert!(output.contains("label\\n\\u{1b}[31m"));
    assert!(!output.contains(&"x".repeat(101)));
    assert!(output.chars().count() < 4 * super::OBSERVATION_DETAIL_CHARS);
}
