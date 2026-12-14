//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it, per engine:
//! SQL Server (`mssql`), PostgreSQL (`postgres`), MySQL and MariaDB (`mysql`), and SQLite (`sqlite`).

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::finding::CheckInfo;
#[cfg(test)]
use culprit_model::t;

pub(crate) mod kit;
pub(crate) mod query_store;

#[cfg(test)]
mod tests;

pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&ConfigCheck];

pub fn config_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_check_kit::settings::CONFIGURATION.info(engines.roster().engines())
}

check!(
    ConfigCheck: config_info,
    kit = run,
    evidence = &[Evidence::Settings, Evidence::ConfigurationApplicability],
);

pub(crate) fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let source = context.source;
    let Some(check) = crate::native_spec(source.engine()).configuration_check(source)? else { return Ok(Vec::new()) };
    context.evaluate(check.as_ref())
}

pub(crate) fn is_on(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}
