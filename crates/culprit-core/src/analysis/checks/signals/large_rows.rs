//! Supply admitted statement-to-table links and optional owner advice to the large-row check.

use super::{Category, CheckInfo, Finding, check_monitoring_query, check_queries_touching, first_verb, t};
use crate::analysis::evidence::Requirement as Evidence;
#[cfg(test)]
use crate::{QueryStat, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributed, Scan};
use culprit_checks::large_rows::{LargeRowsDiagnosis, StatementLink};
#[cfg(test)]
use culprit_checks::large_rows::{StatementUse, TableContext};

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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> LargeRowsDiagnosis {
    let snapshot = source.wire();
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let grammar = source.engine().grammar();
    let links = snapshot
        .tables
        .iter()
        .enumerate()
        .filter(|(_, table)| table.lob_bytes.is_some())
        .map(|(position, table)| {
            let queries = check_queries_touching(snapshot, &table.schema, &table.name, grammar, Some(plans))
                .filter(|(query, plan)| !check_monitoring_query(query, *plan))
                .filter_map(|(query, _)| {
                    snapshot
                        .queries()
                        .iter()
                        .position(|row| std::ptr::eq(row, query))
                        .map(|position| StatementLink { position, writes: writes_rows(&query.text) })
                })
                .collect();
            (position, queries)
        })
        .collect();
    LargeRowsDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), links),
        crate::native_spec(source.engine()).large_value_advice(),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

fn writes_rows(text: &str) -> bool {
    first_verb(text).is_some_and(|(_, word)| word != "select")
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
            let portable = base.workload.as_ref()?.queries.get(position)?;
            Some(StatementUse { query: portable, writes: writes_rows(&query.text) })
        })
        .collect::<Option<Vec<_>>>()?;
    let context = TableContext {
        profile,
        server: &base.server,
        columns: &base.columns,
        earlier: base.sizes_before.as_ref(),
        taken_at: base.taken_at.as_str(),
        workload: base.workload.as_ref(),
    };
    Some(culprit_checks::large_rows::restate(&context, table, facts.clone(), statements))
}
