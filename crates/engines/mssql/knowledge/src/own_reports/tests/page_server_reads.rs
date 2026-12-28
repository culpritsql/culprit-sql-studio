use super::super::page_server_reads::scan_shown;
use super::{granted_policy, redacted_policy};
use crate::{
    presentation::page_server_reads::{query_store_preview, unavailable_json},
    query_store::{
        page_server_reads::report::{CapturedPageServerReadReport, explain_workload_plans},
        statement_report::{QueryStoreStatementBinding, StatementEvidence},
    },
};
use culprit_model::{
    LocalizedText, SourceId, SourceOutcome, SourceState, message, plan::DefinitionPayload, workload::StatementOrigin,
};
use culprit_mssql_portable::{
    PROFILE,
    reports::page_reads::{
        PAGE_SERVER_READS_SOURCE, PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
    },
};
use culprit_protocol::own_scan::LentPlan;

#[test]
fn a_compact_page_read_report_distinguishes_source_gaps_from_the_five_entry_preview() {
    let stats = PageServerReadSummary::NativeFragment {
        native: None,
        executions: "42".into(),
        statistics: Box::new(PageServerReadStatistics {
            availability: PageServerReadAvailability::Available,
            last_pages: Some("18".into()),
            ..Default::default()
        }),
    };
    let plans = ["11", "12", "13", "14", "15", "16"].map(|id| LentPlan {
        query_id: "7",
        plan_id: id,
        query_identity: None,
        plan_identity: None,
        own: &stats,
    });
    let collected = SourceOutcome {
        source: SourceId::parse(PAGE_SERVER_READS_SOURCE).unwrap(),
        state: SourceState::Collected,
        reason: None,
    };
    let mut report: CapturedPageServerReadReport =
        explain_workload_plans(PAGE_SERVER_READS_SOURCE, plans, Some(&collected)).unwrap();
    let show = |report: &CapturedPageServerReadReport| scan_shown(report, "fixture", Some(redacted_policy())).unwrap();
    let summary = show(&report);
    assert_eq!(summary["entries_retained"], 6);
    assert_eq!(summary["entries_presented"], 5);
    assert_eq!(summary["entries_limited"], true);
    assert_eq!(summary["partial"], false);

    report.entries.pop();
    report.source_state = Some(SourceState::Partial);
    let summary = show(&report);
    assert_eq!(summary["entries_limited"], false);
    assert_eq!(summary["partial"], true);
    report.presentation_limited = true;
    report.source_state = Some(SourceState::Collected);
    report.read_complete = false;
    let summary = show(&report);
    assert_eq!(summary["entries_limited"], true);
    assert_eq!(summary["partial"], true);
}

#[test]
fn an_unavailable_report_requires_evidence_or_the_exact_query_store_refusal() {
    let refusal = |source, reason| SourceOutcome {
        source: SourceId::parse(source).unwrap(),
        state: SourceState::Unavailable,
        reason: Some(LocalizedText::new(reason)),
    };
    let marker = message!("view.page_server_reads.invalid");
    assert!(unavailable_json(false, &[], false).is_none());
    assert!(unavailable_json(true, &[], false).is_some());
    assert!(unavailable_json(false, &[], true).is_some());
    assert!(unavailable_json(false, &[refusal("other-source", marker.clone())], false).is_none());
    assert!(
        unavailable_json(false, &[refusal(PAGE_SERVER_READS_SOURCE, message!("view.compilation.invalid"))], false)
            .is_none()
    );
    let refused = unavailable_json(false, &[refusal(PAGE_SERVER_READS_SOURCE, marker)], false).unwrap();
    assert_eq!(refused["read_complete"], false);
    assert_eq!(refused["raw_evidence_present"], false);
}

#[test]
fn a_truncated_statement_cannot_be_redacted_without_the_rest_of_its_literal() {
    let sql = |text| DefinitionPayload::sql_with_grammar(text, PROFILE.grammar());
    let preview = |payload: &DefinitionPayload| {
        StatementEvidence {
            binding: QueryStoreStatementBinding::Captured,
            payload,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            definition: None,
        }
        .explanation(message!("view.page_server_reads.title"))
    };
    let complete = preview(&sql("SELECT 1 FROM dbo.orders"));
    assert!(query_store_preview(&complete, redacted_policy()).is_some());
    let mut truncated = complete;
    truncated.preview = Some("SELECT 'unfinished".into());
    truncated.preview_truncated = true;
    assert!(query_store_preview(&truncated, redacted_policy()).is_none());
    assert_eq!(query_store_preview(&truncated, granted_policy()), truncated.preview);
}
