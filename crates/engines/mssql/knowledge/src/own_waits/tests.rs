use super::*;
use crate::{
    authority::fixture,
    plan_cache::runtime::spills_report::explain_saved_with_definitions,
    reads::DeclaredRead,
    test_support::{
        engine,
        saved::{Source, capture, scan::Scan},
    },
};
use culprit_model::{SourceId, SourceState, disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_mssql_portable::reports::{
    compilation::{QueryStoreDefinitionNamespace, QueryStoreDefinitionRead},
    page_reads::{
        PAGE_SERVER_READS_SOURCE, PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
    },
};

struct Previous(MssqlReport);
impl Lends<MssqlReport> for Previous {
    fn lend(&self) -> Option<&MssqlReport> {
        Some(&self.0)
    }
}

fn context(sections: &[Previous]) -> WaitReportContext<'_, Previous> {
    WaitReportContext { scan_id: "scan", policy: SqlDisclosure::redacted(engine()), sections }
}

fn spills(
    current: Result<Option<CompletedSpillReport>>,
    outcomes: &[SourceOutcome],
    sections: &[Previous],
) -> Vec<(&'static str, Value)> {
    let mut fields = Vec::new();
    attach_completed_spills(&mut fields, current, outcomes, &context(sections));
    fields
}

#[test]
fn an_unasked_spill_report_is_silent_and_a_missing_or_rejected_read_is_unavailable() {
    assert!(spills(Ok(None), &[], &[]).is_empty());
    let refused = spills(Err(DeliveryProblem::Integrity.error()), &[], &[]);
    assert_eq!(refused[0].0, "completed_spills_unavailable");
    let source = SourceOutcome {
        source: SourceId::parse(DeclaredRead::CachedRuntime.capture()).unwrap(),
        state: SourceState::Unavailable,
        reason: None,
    };
    let gap = spills(Ok(None), &[source], &[]);
    assert_eq!(gap[0].0, "completed_spills_unavailable");
    assert_eq!(gap[0].1["sources"].as_array().unwrap().len(), 1);
}

#[test]
fn a_valid_empty_read_supplies_the_answer_but_a_previous_section_cannot_replace_it() {
    let runtime = DeclaredRead::CachedRuntime;
    let mut source = Source::snapshot(fixture::local().0, runtime.dataset(), runtime.source(), 0, true);
    source.name = runtime.capture().into();
    let report = explain_saved_with_definitions(&source.read(&capture("runtime"), &[]), None).unwrap();
    let original = spills(Ok(Some(report.clone())), &[], &[]);
    assert_eq!(original[0].0, "completed_spills");
    assert_eq!(original[0].1["observed_rows"], 0);
    let previous = [Previous(MssqlReport::CompletedSpills(Box::new(report)))];
    let gap = spills(Ok(None), &[], &previous);
    assert_eq!(gap[0].0, "completed_spills_unavailable");
    assert!(gap[0].1.get("observed_rows").is_none());
}

fn page_fields(scan: &Scan, previous: &[Previous]) -> Vec<(&'static str, Value)> {
    let mut fields = Vec::new();
    attach_page_server_reads(&mut fields, scan, &[], &context(previous)).unwrap();
    fields
}

#[test]
fn page_read_replay_distinguishes_a_missing_plan_from_an_unavailable_definition() {
    let mut scan = Scan::new(&fixture::local().0.target);
    assert!(page_fields(&scan, &[]).is_empty());
    scan.plan = Some(PageServerReadSummary::NativeFragment {
        native: None,
        executions: "42".into(),
        statistics: Box::new(PageServerReadStatistics {
            availability: PageServerReadAvailability::Available,
            last_pages: Some("18".into()),
            ..Default::default()
        }),
    });
    let missing_source = page_fields(&scan, &[]);
    assert_eq!(missing_source[0].0, "page_server_reads_unavailable");
    assert_eq!(missing_source[0].1["raw_evidence_present"], true);
    scan.statements_from = Some(PAGE_SERVER_READS_SOURCE);
    let answers = page_fields(&scan, &[]);
    assert_eq!(answers[0].0, "page_server_reads");
    assert_eq!(answers[0].1["definition_evidence_unavailable"], false);
    let mut stored: CapturedPageServerReadReport =
        own_reports::page_server_reads::explain(&scan, &[]).unwrap().unwrap();
    stored.definition_read = Some(Box::new(QueryStoreDefinitionRead {
        namespace: QueryStoreDefinitionNamespace::Matched,
        selected_rows: 1,
        observed_rows: 1,
        read_complete: true,
    }));
    let previous = [Previous(MssqlReport::PageServerReads(Box::new(stored)))];
    assert_eq!(page_fields(&scan, &previous)[0].1["definition_evidence_unavailable"], true);
    scan.plan = None;
    let missing_plan = page_fields(&scan, &previous);
    assert_eq!(missing_plan[0].0, "page_server_reads_unavailable");
    assert_eq!(missing_plan[0].1["raw_evidence_present"], false);
}
