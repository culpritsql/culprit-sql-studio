//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it, per engine:
//! SQL Server (`mssql`), PostgreSQL (`postgres`), MySQL and MariaDB (`mysql`), and SQLite (`sqlite`).

use crate::analysis::evidence::Requirement as Evidence;
pub(crate) use crate::analysis::support::{
    Handle, SettingChange, app_queries_in, base_score, check_query_plan, counter_days, counter_days_for_rate,
    counter_rate_per_day, counters_may_be_reset_in, days_between, days_counted, qualified_in, query_handle,
    setting_change_in, severity_for_time, severity_for_time_of, statement_handle_of, subject,
};
#[cfg(test)]
pub(crate) use crate::analysis::support::{finding, score_for_share};
pub(crate) use crate::{EngineAccess, Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Fix, ServerInfo, Severity, Unit, format, t};

pub(crate) mod kit;
pub(crate) mod query_store;

#[cfg(test)]
mod tests;

#[cfg(test)]
use crate::analysis::checks::{mssql::config as mssql, mysql::config as mysql, postgres::config as postgres};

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
) -> crate::Result<Vec<Finding>> {
    let Some(check) = kit_check(source)? else { return Ok(Vec::new()) };
    Ok(check.run(scan)?.into_iter().map(Finding::from).collect())
}

pub(crate) fn kit_check<'s>(
    source: crate::ResolvedSnapshot<'s>,
) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
    crate::native_spec(source.engine()).configuration_check(
        source.wire(),
        EngineAccess::admitted(source.engine()),
        crate::CheckEngines::Admitted(source.roster()).plans(),
    )
}

pub(crate) fn value<'a>(snapshot: &'a Snapshot, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|n| snapshot.setting(n).map(|s| s.value.as_str()))
}

pub(crate) fn number(snapshot: &Snapshot, name: &str) -> Option<f64> {
    value(snapshot, &[name]).and_then(|v| v.trim().parse::<f64>().ok())
}

pub(crate) fn is_on(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}

pub(crate) use culprit_check_kit::settings::settings_change as settings_change_in;

/// A SQL Server server option through [`setting_change_in`]: `sp_configure` with advanced options shown (it refuses
/// them otherwise) on a server you manage or a Managed Instance; the DB parameter group on RDS.
pub(crate) fn server_option_in(
    server: &ServerInfo,
    name: &str,
    value: &str,
    profile: &crate::Profile,
) -> SettingChange {
    let mut change = setting_change_in(server, name, value, profile);
    change.sql = change.sql.map(|sql| format!("EXEC sp_configure 'show advanced options', 1;\nRECONFIGURE;\n{sql}"));
    change
}

/// SQL shape identifies a candidate, but aggregate lock waits cannot establish what caused a wait.
pub(crate) fn row_versioning_candidate(query: &crate::QueryStat, plans: Option<crate::CheckPlans<'_>>) -> bool {
    matches!(statement_handle_of(&query.text), Handle::Read(_))
        && crate::analysis::queries::kind_of_with_plan(query, check_query_plan(query, plans).map(|p| p.wire()))
            != crate::analysis::queries::StatementKind::Locking
}
