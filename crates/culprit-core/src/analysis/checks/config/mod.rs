//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it, per engine:
//! SQL Server (`mssql`), PostgreSQL (`postgres`), MySQL and MariaDB (`mysql`), and SQLite (`sqlite`).

use crate::analysis::evidence::Requirement as Evidence;
pub(crate) use crate::analysis::support::*;
pub(crate) use crate::{Check, EngineAccess, Finding, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
pub(crate) use culprit_model::{Capability, Fix, Metric, ServerInfo, Severity, Unit, format, t};

pub(crate) mod kit;
pub(crate) mod query_store;

#[cfg(test)]
mod tests;

use crate::analysis::checks::mssql::config as mssql;
use crate::analysis::checks::mysql::config as mysql;
use crate::analysis::checks::postgres::config as postgres;
use crate::analysis::checks::sqlite::config as sqlite;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] = &[&ConfigCheck];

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
    ConfigCheck: config_info, select = roster,
    decide = config_cases, policy = plans,
    render = config_finding,
    case<'s> = (EngineAccess, ConfigCase<'s>),
    evidence = &[Evidence::Settings, Evidence::ConfigurationApplicability],
);

/// A configuration decision retains the wording function of the owner that made it.
pub struct ConfigCase<'s> {
    word: Box<dyn ConfigurationWords + 's>,
}

impl<'s> ConfigCase<'s> {
    pub(crate) fn new(word: impl FnOnce(&Snapshot, EngineAccess) -> Finding + Send + Sync + 's) -> Self {
        Self { word: Box::new(word) }
    }
}

trait ConfigurationWords: Send + Sync {
    fn render(self: Box<Self>, snapshot: &Snapshot, access: EngineAccess) -> Finding;
}

impl<F> ConfigurationWords for F
where
    F: FnOnce(&Snapshot, EngineAccess) -> Finding + Send + Sync,
{
    fn render(self: Box<Self>, snapshot: &Snapshot, access: EngineAccess) -> Finding {
        self(snapshot, access)
    }
}

fn config_cases<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<(EngineAccess, ConfigCase<'s>)> {
    crate::native_spec(access.resolved().expect("check access is admitted"))
        .configuration_cases(snapshot, access, plans)
        .into_iter()
        .map(|case| (access, case))
        .collect()
}

fn config_finding(snapshot: &Snapshot, (access, case): (EngineAccess, ConfigCase<'_>)) -> Finding {
    case.word.render(snapshot, access)
}

/// Choose the same configuration registration as the retained entry, after the caller admits the scan.
pub(crate) fn kit_check<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> culprit_model::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
    use crate::engine_ids;

    access.require_owner(&snapshot.server.engine)?;
    let owner = access.id();
    let check: Box<dyn culprit_check_kit::Check + 's> = if owner == engine_ids::MSSQL {
        Box::new(mssql::MssqlConfigDiagnosis::from_snapshot(snapshot, access, plans)?)
    } else if owner == engine_ids::POSTGRES {
        Box::new(postgres::PostgresConfigDiagnosis::from_snapshot(snapshot, access)?)
    } else if owner == engine_ids::MYSQL {
        Box::new(mysql::MysqlConfigDiagnosis::from_snapshot(snapshot, access)?)
    } else if owner == engine_ids::SQLITE {
        Box::new(sqlite::SqliteConfigDiagnosis::from_snapshot(snapshot)?)
    } else {
        return Ok(None);
    };
    Ok(Some(check))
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

/// Several settings changed together, worded the way [`setting_change_in`] words one: one sentence naming them all, and
/// the statements, on a server where they run.
pub(crate) fn settings_change_in(
    server: &ServerInfo,
    changes: &[(&str, &str)],
    profile: &crate::Profile,
) -> SettingChange {
    let Some(((last, last_value), lead)) = changes.split_last() else {
        return SettingChange { how: String::new(), sql: None };
    };
    let each: Vec<SettingChange> = changes.iter().map(|(n, v)| setting_change_in(server, n, v, profile)).collect();
    let sql: Vec<String> = each.iter().filter_map(|c| c.sql.clone()).collect();
    // On a managed service a setting kept per database is set with SQL, the others in the platform's control: one
    // sentence can't say both, so each says its own.
    let per_database = server.platform().is_some_and(|p| p.settings_control().is_some())
        && changes.iter().any(|(n, v)| profile.database_setting(profile.server_policy(server), n, v).is_some());
    if per_database {
        let how: Vec<String> = each.into_iter().map(|c| c.how).collect();
        return SettingChange { how: how.join(" "), sql: (!sql.is_empty()).then(|| sql.join("\n")) };
    }
    // "a to 1, b to 2 and c": every setting but the last with its value, the last one's said by `setting_change_in`.
    let mut names: Vec<String> =
        lead.iter().map(|(n, v)| t!("check.config.setting_to", setting = *n, value = *v)).collect();
    names.push(last.to_string());
    let mut change = setting_change_in(server, &format::list(&names), last_value, profile);
    change.sql = (!sql.is_empty()).then(|| sql.join("\n"));
    change
}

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
