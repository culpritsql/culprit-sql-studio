//! How often the plans of the scan's statements had to read pages from a page server.
use super::explained;
use crate::{
    facts::scan::OwnScan,
    query_store::page_server_reads::report::{PageServerReadReport, explain_scan},
    read_sources::query_store::QUERY_STORE,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{SourceOutcome, message};

pub fn explain<Scan: OwnScan, Ref, Read>(
    scan: &Scan,
    sources: &[SourceOutcome],
) -> culprit_model::Result<Option<PageServerReadReport<Ref, Read>>> {
    let Some(statements_from) = scan.statements_from() else { return Ok(None) };
    explain_scan(statements_from, scan.plans(), sources)
}

pub fn scanned<Scan: OwnScan, Ref, Read>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<PageServerReadReport<Ref, Read>, Refused>> {
    let report = explain(scan, context.sources);
    explained(QUERY_STORE.id, message!("view.page_server_reads.invalid"), report)?.transpose()
}
