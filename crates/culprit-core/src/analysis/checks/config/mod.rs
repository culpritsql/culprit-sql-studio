//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it, per engine:
//! SQL Server (`mssql`), PostgreSQL (`postgres`), MySQL and MariaDB (`mysql`), and SQLite (`sqlite`).

use crate::analysis::evidence::Requirement as Evidence;
pub(crate) use crate::analysis::support::{app_queries_in, query_handle};
use crate::analysis::support::{check_query_plan, statement_handle_of};
use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_check_kit::statement_handle::Handle;
use culprit_model::engine_access::EngineAccess;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::t;

pub(crate) mod kit;
pub(crate) mod query_store;

#[cfg(test)]
mod tests;

pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&ConfigCheck];

pub fn config_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse("config").expect("registered check id"),
        title: t!("check.config.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.config),
        requires: vec![],
        description: t!("check.config.info.description"),
    }
}

check!(
    ConfigCheck: config_info,
    kit = run,
    evidence = &[Evidence::Settings, Evidence::ConfigurationApplicability],
);

pub(crate) fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    let Some(check) = kit_check(source)? else { return Ok(Vec::new()) };
    Ok(check.run(scan)?.into_iter().map(Finding::from).collect())
}

pub(crate) fn kit_check<'s>(
    source: crate::ResolvedSnapshot<'s>,
) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
    crate::native_spec(source.engine()).configuration_check(
        source.wire(),
        EngineAccess::admitted(source.engine()),
        crate::CheckEngines::Admitted(source.roster()).plans(),
    )
}

pub(crate) fn value<'a>(snapshot: &'a Snapshot, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|n| snapshot.setting(n).map(|s| s.value.as_str()))
}

pub(crate) fn is_on(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

/// SQL shape identifies a candidate, but aggregate lock waits cannot establish what caused a wait.
pub(crate) fn row_versioning_candidate(
    query: &crate::QueryStat,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> bool {
    matches!(statement_handle_of(&query.text), Handle::Read(_))
        && crate::analysis::queries::kind_of_with_plan(query, check_query_plan(query, plans).map(|p| p.wire()))
            != crate::analysis::queries::StatementKind::Locking
}
