//! Bind table advice to the same admitted scan and policies as the workload checks.

use super::{Category, CheckInfo, Finding, t};
use crate::analysis::evidence::Requirement as Evidence;
#[cfg(test)]
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::Scan;
use culprit_checks::large_rows::LargeRowsDiagnosis;

const ID: &str = "large-rows";

pub fn large_rows_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.large_rows.info.title"),
        category: Category::Maintenance,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.large_rows.info.description"),
    }
}

check!(
    LargeRowsCheck: large_rows_info,
    kit = run,
    evidence = &[Evidence::Tables(culprit_check_kit::evidence::requirements::TableMeasure::RowSize)],
);

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &culprit_model::SnapshotBase,
) -> LargeRowsDiagnosis<'a> {
    LargeRowsDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::scan_origin(source, base),
        source.plans(),
        source.policies(),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
pub(crate) fn restate_large_rows(snapshot: &Snapshot, finding: &Finding, listed: &[&QueryStat]) -> Option<String> {
    restate_large_rows_in(snapshot, finding, listed, crate::analysis::test_engine_access(snapshot).profile())
}

#[cfg(test)]
pub(crate) fn restate_large_rows_in(
    snapshot: &Snapshot,
    finding: &Finding,
    listed: &[&QueryStat],
    profile: &'static culprit_model::Profile,
) -> Option<String> {
    let facts = finding.facts.large_rows.as_ref()?;
    let source = snapshot.checked_pair().ok()?;
    let base = source.base().fields();
    let table = base.tables.iter().find(|table| table.qualified().eq_ignore_ascii_case(&finding.subject.name))?;
    let statements = listed
        .iter()
        .map(|query| {
            let position = snapshot.queries().iter().position(|row| std::ptr::eq(row, *query))?;
            base.workload.as_ref()?.queries.get(position)
        })
        .collect::<Option<Vec<_>>>()?;
    let context = culprit_checks::large_rows::TableContext {
        profile,
        server: &base.server,
        columns: &base.columns,
        earlier: base.sizes_before.as_ref(),
        taken_at: base.taken_at.as_str(),
        workload: base.workload.as_ref(),
    };
    Some(culprit_checks::large_rows::restate(&context, table, facts.clone(), statements))
}
