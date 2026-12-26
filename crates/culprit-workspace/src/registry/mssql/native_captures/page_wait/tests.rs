use super::*;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION, digest};
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::reports::focus::FocusSourceState;
fn focus() -> ActivityWaitFocus {
    culprit_core::telemetry::fixture::recorded::page_wait_evidence_cases()
        .into_iter()
        .find_map(|(source, _)| match source.observation {
            SourceObservation::Snapshot {
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::FocusedPageWaitScope {
                        result,
                    })),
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
    }
}
#[test]
fn ended_control_requires_the_same_original_and_known_source_without_current_rows_or_page_permission() {
    let focus = focus();
    for request in [PageWaitRequestState::Missing, PageWaitRequestState::Changed] {
        let mut result = result(&focus);
        result.request = request;
        require_ended_focus(&focus, &result, 0, 0).unwrap();
    }
    for mutation in ["source", "request", "wait", "receipt", "native-rows", "body"] {
        let mut result = result(&focus);
        let mut native_rows = 0;
        let mut rows = 0;
        match mutation {
            "source" => result.source = FocusSourceState::Unverified,
            "request" => result.request = PageWaitRequestState::SameStatement,
            "wait" => result.wait = PageWaitRelation::OriginalObserved,
            "receipt" => result.focus.participant.parent.manifest_sha256 = digest(b"foreign original"),
            "native-rows" => native_rows = 1,
            _ => rows = 1,
        }
        assert!(require_ended_focus(&focus, &result, native_rows, rows).is_err(), "{mutation}");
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
    let mut report = culprit_core::analysis::page_waits::explain(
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
    report.recorded_incident.as_mut().unwrap().original.manifest_sha256 = digest(b"later context");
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
    };
    assert_eq!(enrichment_observed(&metrics), Some(false));
    metrics.templates[0].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert_eq!(enrichment_observed(&metrics), None);
    let forbidden = "SELECT page_id FROM sys.dm_db_page_info(7,1,42,'LIMITED')";
    metrics.templates[0].statement = DefinitionPayload::Available {
        text: forbidden.into(),
        sha256: culprit_model::Digest::sha256(forbidden.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
    };
    assert_eq!(enrichment_observed(&metrics), Some(true));
}
