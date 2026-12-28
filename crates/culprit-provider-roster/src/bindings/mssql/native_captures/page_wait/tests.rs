use super::*;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION, digest};
use culprit_mssql::request_work::page_waits::{
    PageReadOnce, PageWaitAddress, PageWaitRecheck, PageWaitRelation, PageWaitRequestState, PageWaitResolution,
};
use culprit_mssql_portable::reports::focus::FocusSourceState;
fn focus() -> ActivityWaitFocus {
    culprit_core::telemetry::fixture::recorded::page_wait_evidence_cases()
        .into_iter()
        .find_map(|(source, _)| match source.observation {
            SourceObservation::Snapshot {
                scope: Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::FocusedPageWaitScope { result })),
                ..
            } => Some(result.focus),
            _ => None,
        })
        .expect("an original native page-wait focus")
}
fn result(focus: &ActivityWaitFocus) -> ActivityWaitFocusResult {
    ActivityWaitFocusResult {
        focus: focus.clone(),
        observed_from: focus.participant.original_observed_at.clone(),
        observed_until: focus.participant.original_observed_at.clone(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters: None,
    }
}
/// The request of the poll, whose page was read after its wait.
fn page(focus: &ActivityWaitFocus) -> PageWaitObservation {
    let at = focus.participant.original_observed_at.clone();
    let numbers = focus.resource.native.id.split(':').map(|part| part.parse().unwrap()).collect::<Vec<u32>>();
    let address = PageWaitAddress { database_id: numbers[0], file_id: numbers[1], page_id: numbers[2] };
    PageWaitObservation {
        source: culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
        observed_from: at.clone(),
        observed_until: at.clone(),
        request: focus.participant.original.clone(),
        task_wait: None,
        before_check: Some(PageWaitRecheck {
            observed_at: at.clone(),
            request: PageWaitRequestState::Missing,
            wait: PageWaitRelation::Unqualified,
        }),
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resource: focus.resource.clone(),
        observed_address: Some(address),
        resolution: PageWaitResolution::ReadOnce,
        target: None,
        index_operations: None,
        read_once: Some(PageReadOnce::new(address, at.clone(), at, None)),
    }
}
fn record(page: PageWaitObservation) -> TelemetryRecord {
    TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        page.source.clone(),
        page.key().unwrap(),
        culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::PageWait(Box::new(page))),
    ))
}
#[test]
fn ended_control_requires_the_same_original_and_known_source_and_only_the_page_of_that_request() {
    let focus = focus();
    let ended = record(page(&focus));
    for request in [PageWaitRequestState::Missing, PageWaitRequestState::Changed] {
        let mut result = result(&focus);
        result.request = request;
        require_ended_focus(&focus, &result, &[&ended]).unwrap();
    }
    let mut other = page(&focus);
    other.request.key.session.id = "another session".into();
    let other = record(other);
    for mutation in ["source", "request", "wait", "receipt", "no-row", "second-row", "another-request"] {
        let mut result = result(&focus);
        let mut rows = vec![&ended];
        match mutation {
            "source" => result.source = FocusSourceState::Unverified,
            "request" => result.request = PageWaitRequestState::SameStatement,
            "wait" => result.wait = PageWaitRelation::OriginalObserved,
            "receipt" => result.focus.participant.parent.manifest_sha256 = digest(b"foreign original").into(),
            "no-row" => rows.clear(),
            "second-row" => rows.push(&ended),
            _ => rows = vec![&other],
        }
        assert!(require_ended_focus(&focus, &result, &rows).is_err(), "{mutation}");
    }
}
#[test]
fn retained_original_expectation_redacts_only_original_sql_and_refuses_any_later_context() {
    let roster = culprit_portable_roster::builtin_roster();
    let focus = focus();
    let expected = match &focus.participant.original.statement {
        DefinitionPayload::Available { text, .. } => DefinitionPayload::sql_with_grammar(
            text,
            roster.require(&focus.participant.target.engine()).unwrap().grammar(),
        ),
        unavailable @ DefinitionPayload::Unavailable { .. } => unavailable.clone(),
    };
    let mut report = crate::mssql::page_waits::explain(
        &[],
        None,
        None,
        culprit_model::engine_access::EngineAccess::admitted(owner()),
    )
    .unwrap();
    report.recorded_incident = Some(culprit_mssql::request_work::page_waits::report::PageWaitRecordedIncident {
        original: focus.participant.parent.clone(),
        observed_at: focus.participant.original_observed_at.clone(),
        request: focus.participant.original.key.clone(),
        resource: focus.resource.clone(),
        sql: expected,
        code: None,
        client: None,
    });
    require_original_incident(&focus, &report).unwrap();
    report.recorded_incident.as_mut().unwrap().original.manifest_sha256 = digest(b"later context").into();
    assert!(require_original_incident(&focus, &report).is_err());
}

#[test]
fn unavailable_template_previews_never_become_a_zero_enrichment_or_native_cost_claim() {
    let recorder = culprit_read::ReadMetricsRecorder::with_grammar(owner().grammar());
    let id = recorder.begin("SELECT 1");
    recorder.finish(id.as_deref(), Duration::ZERO, &Default::default(), &Default::default());
    let mut metrics = culprit_core::telemetry::ReadWorkMetrics::from(recorder.snapshot().unwrap());
    let safe = "SELECT 1";
    metrics.templates[0].statement = DefinitionPayload::Available {
        text: safe.into(),
        sha256: culprit_model::Digest::sha256(safe.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    assert_eq!(enrichment_observed(&metrics), Some(false));
    metrics.templates[0].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert_eq!(enrichment_observed(&metrics), None);
    let forbidden = "SELECT text FROM sys.dm_exec_sql_text(0x01)";
    metrics.templates[0].statement = DefinitionPayload::Available {
        text: forbidden.into(),
        sha256: culprit_model::Digest::sha256(forbidden.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    assert_eq!(enrichment_observed(&metrics), Some(true));
}

fn recalled_page_wait() -> (ActivityWaitFocus, AskedChain, ActivityWaitFocusResult) {
    use culprit_protocol::activity::ChainAnswer;
    let focus = focus();
    let lead = ChainMember::of(&focus.participant.original);
    let mut statement = lead.clone();
    statement.key.session.id = "91".into();
    let mut code = culprit_mssql::request_work::mssql_request_code(&"02".repeat(44), 5).unwrap();
    *code.batch_mut().unwrap() = DefinitionPayload::from_redacted_text("SET NOCOUNT ON; SELECT ?".into());
    let mut batch = statement.clone();
    batch.key.session.id = "92".into();
    batch.statement = None;
    batch.code = Some(code.identity.clone());
    let asked = AskedChain::of([statement, batch]);
    let exact = |member| ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("SELECT ?".into()),
        ..ChainAnswer::about(member)
    };
    let answers = vec![
        exact(&lead),
        exact(&asked.members[0]),
        ChainAnswer { code: Some(code), ..ChainAnswer::about(&asked.members[1]) },
    ];
    let mut result = result(&focus);
    result.waiters = Some(focus.participant.take_answers(&asked, answers, vec![]));
    (focus, asked, result)
}

#[test]
fn retired_work_keeps_exact_statements_and_whole_batches_distinct() {
    let (focus, asked, result) = recalled_page_wait();
    assert_eq!(
        require_texts_of_everybody(&focus, &asked, &result).unwrap(),
        RecalledTexts { statements: 2, batches: 1 }
    );
}

#[test]
fn a_batch_cannot_replace_the_lead_or_another_waiters_exact_statement() {
    for actor in [0, 1] {
        let (focus, asked, mut result) = recalled_page_wait();
        let answers = &mut result.waiters.as_mut().unwrap().answers;
        answers[actor].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        answers[actor].code = answers[2].code.clone();
        let error = require_texts_of_everybody(&focus, &asked, &result).unwrap_err();
        assert!(error.message.contains("Missing"));
        assert!(!error.message.contains("SELECT"));
    }
}

#[test]
fn recall_requires_the_whole_question_and_refuses_unrelated_or_incomplete_texts() {
    use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};
    for case in [
        "missing-lead",
        "missing-peer",
        "foreign-focus",
        "different-work",
        "wrong-batch",
        "empty",
        "cut",
        "missing-part",
        "no-reply",
    ] {
        let (focus, asked, mut result) = recalled_page_wait();
        let said = result.waiters.as_mut().unwrap();
        match case {
            "missing-lead" => {
                said.answers.remove(0);
            }
            "missing-peer" => {
                said.answers.remove(1);
            }
            "foreign-focus" => result.focus.participant.parent.manifest_sha256 = digest(b"foreign").into(),
            "different-work" => said.answers[1].query_hash = Some("foreign".into()),
            "wrong-batch" => {
                let code = said.answers[2].code.as_mut().unwrap();
                code.identity = culprit_mssql::request_work::mssql_request_code_identity(&"02".repeat(44), 6).unwrap();
            }
            "empty" => said.answers[0].statement = DefinitionPayload::from_redacted_text(" ".into()),
            "cut" => said.answers[0].statement = said.answers[0].statement.clone().with_cut(true),
            "missing-part" => {
                said.missing.push(MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime })
            }
            "no-reply" => result.waiters = None,
            _ => unreachable!(),
        }
        assert!(require_texts_of_everybody(&focus, &asked, &result).is_err(), "{case}");
    }
}
