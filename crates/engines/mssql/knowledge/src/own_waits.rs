//! SQL Server's retained wait drill-downs: completed spills from the plan cache and page-server reads from Query Store.

use crate::{
    facts::{
        scan::{self, OwnScan, SourceOf},
        snapshot::FactIn,
    },
    own_reports::{self, MssqlReport},
    plan_cache::runtime::read::StatementSource,
    presentation,
    query_store::page_server_reads::report::CapturedPageServerReadReport,
};
use culprit_check_kit::{
    evidence::requirements::ScanEvidenceSource,
    own_waits::{BesideWaits, OwnWaits, WaitReportContext},
};
use culprit_model::{Result, waits::ActivityHistory};
use culprit_protocol::{own_rows::Lends, own_scan::RowOf};
use serde_json::{Value, json};

impl Lends<MssqlReport> for () {
    fn lend(&self) -> Option<&MssqlReport> {
        None
    }
}

impl<Scan, Report> OwnWaits<Scan, Report> for FactIn<RowOf<Scan>>
where
    Scan: OwnScan + ScanEvidenceSource,
    SourceOf<Scan>: StatementSource,
    Report: Lends<MssqlReport>,
{
    const REEXPLAINED_REPORTS: &'static [&'static str] = &["completed_spills", "page_server_reads"];

    fn activity(_scan: &Scan) -> Option<&ActivityHistory> {
        None
    }

    fn beside(_scan: &Scan) -> BesideWaits {
        BesideWaits::default()
    }

    fn beside_reports(scan: &Scan, context: &WaitReportContext<'_, Report>) -> Result<Vec<(&'static str, Value)>> {
        let mut fields = Vec::new();
        attach_completed_spills(&mut fields, scan, context);
        attach_page_server_reads(&mut fields, scan, context)?;
        Ok(fields)
    }
}

fn attach_completed_spills<Scan, Report>(
    fields: &mut Vec<(&'static str, Value)>,
    scan: &Scan,
    context: &WaitReportContext<'_, Report>,
) where
    Scan: OwnScan + ScanEvidenceSource,
    SourceOf<Scan>: StatementSource,
    Report: Lends<MssqlReport>,
{
    let unavailable = || {
        let sources: Vec<_> = scan::cached_runtime_sources(scan.sources()).cloned().collect();
        let had_section =
            context.sections.iter().filter_map(Lends::lend).any(|own| matches!(own, MssqlReport::CompletedSpills(_)));
        (scan::cached_runtime(scan).is_some() || had_section || !sources.is_empty()).then(|| {
            json!({
                "reason": presentation::completed_spills_invalid_reason(),
                "sources": own_reports::completed_spills::shown_sources(&sources),
            })
        })
    };

    match own_reports::completed_spills::explain(scan, scan.server(), scan.identity()) {
        Ok(Some(view)) => match own_reports::completed_spills::try_shown(&view, context.policy) {
            Ok(value) => fields.push(("completed_spills", value)),
            Err(_) => {
                if let Some(gap) = unavailable() {
                    fields.push(("completed_spills_unavailable", gap));
                }
            }
        },
        Ok(None) => {}
        Err(_) => {
            if let Some(gap) = unavailable() {
                fields.push(("completed_spills_unavailable", gap));
            }
        }
    }
}

fn attach_page_server_reads<Scan, Report>(
    fields: &mut Vec<(&'static str, Value)>,
    scan: &Scan,
    context: &WaitReportContext<'_, Report>,
) -> Result<()>
where
    Scan: OwnScan + ScanEvidenceSource,
    Report: Lends<MssqlReport>,
{
    let previous_section = context.sections.iter().filter_map(Lends::lend).find_map(|own| match own {
        MssqlReport::PageServerReads(previous) => Some(previous.as_ref()),
        _ => None,
    });

    match own_reports::page_server_reads::explain::<Scan, _, _>(scan, scan.sources()) {
        Ok(Some(view)) => {
            let view: CapturedPageServerReadReport = view;
            let mut compact = own_reports::page_server_reads::scan_shown(&view, context.scan_id, Some(context.policy))?;
            compact["definition_evidence_unavailable"] = json!(
                previous_section.is_some_and(|previous| previous.definition_read.is_some())
                    && view.definition_read.is_none()
            );
            fields.push(("page_server_reads", compact));
        }
        Ok(None) | Err(_) => {
            let raw = scan.plans().next().is_some();
            if let Some(gap) =
                presentation::page_server_reads::unavailable_json(raw, scan.sources(), previous_section.is_some())
            {
                fields.push(("page_server_reads_unavailable", gap));
            }
        }
    }
    Ok(())
}
