//! Whether the server records who changes rights and objects. Each product has its own plugin for that, and its variables
//! are there only when it is loaded.

use std::collections::HashMap;

use culprit_model::{Coverage, Platform, SourceState};

use crate::{
    probe::Probe,
    reads::{Flavor, session::QueryRead, sources},
};

const GENERAL_LOG: &str = "general_log";
/// MariaDB, and its plugin in Amazon RDS and Aurora.
const MARIADB: &str = "server_audit_logging";
/// Azure Database for MySQL.
const AZURE: &str = "audit_log_enabled";
/// MySQL Enterprise and Percona Server.
const POLICY: &str = "audit_log_policy";
const DISABLED: &str = "audit_log_disable";
/// The component of Percona Server 8.4.
const COMPONENT: &str = "audit_log_filter.file";
const COMPONENT_DISABLED: &str = "audit_log_filter.disable";

pub const VARIABLES: [&str; 7] = [GENERAL_LOG, MARIADB, AZURE, POLICY, DISABLED, COMPONENT, COMPONENT_DISABLED];

pub(crate) async fn read(conn: &mut impl QueryRead, probe: &Probe, coverage: &mut Coverage) -> Option<bool> {
    let found = crate::reads::variables::variables(conn, &VARIABLES).await;
    let found = found.map(|found| is_kept(&found.into_iter().collect()));
    if matches!(found, Ok(Some(false))) && !shows_its_plugin(probe) {
        let why = culprit_model::message!("provider.mysql.audit_trail.hidden");
        coverage.recorded(&sources::AUDIT_TRAIL, SourceState::Unavailable, why);
        return None;
    }
    coverage.read(&sources::AUDIT_TRAIL, found).flatten()
}

/// Whether the plugin that this server can have adds one of the variables. The community edition of MySQL has none, and
/// Cloud SQL lists its own only under `SHOW PLUGINS`.
fn shows_its_plugin(probe: &Probe) -> bool {
    let is_managed = matches!(
        probe.platform,
        Some(Platform::AmazonRds | Platform::AmazonAurora | Platform::AzureDatabase | Platform::MariaDbCloud)
    );
    let has_plugin = probe.flavor == Flavor::Mariadb
        || ["Percona", "Enterprise"].iter().any(|edition| probe.comment.contains(edition));
    is_managed || (has_plugin && probe.platform != Some(Platform::GoogleCloudSql))
}

/// Every server has a general log, so without that variable nobody answered.
fn is_kept(variables: &HashMap<String, String>) -> Option<bool> {
    let is_on = |name: &str| variables.get(name).is_some_and(|value| matches!(value.as_str(), "ON" | "on" | "1"));
    variables.get(GENERAL_LOG)?;
    let by_policy = variables.get(POLICY).is_some_and(|policy| !policy.eq_ignore_ascii_case("none"));
    Some(
        is_on(GENERAL_LOG)
            || is_on(MARIADB)
            || is_on(AZURE)
            || (by_policy && !is_on(DISABLED))
            || (variables.contains_key(COMPONENT) && !is_on(COMPONENT_DISABLED)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_may_ask_for_each_of_these_variables() {
        assert!(crate::settings::VariableSet::Configuration.query(&VARIABLES).is_ok());
    }

    #[test]
    fn only_an_edition_with_a_visible_plugin_can_miss_a_trail() {
        let of = |flavor, comment: &str, platform| {
            let probe =
                Probe { comment: comment.into(), platform, ..crate::reads::acquire::probe::fixture(flavor, true) };
            shows_its_plugin(&probe)
        };
        assert!(of(Flavor::Mariadb, "mariadb.org binary distribution", None));
        assert!(of(Flavor::Mysql, "MySQL Enterprise Server - Commercial", None));
        assert!(of(Flavor::Mysql, "Percona Server (GPL), Release 27", None));
        assert!(of(Flavor::Mysql, "Source distribution", Some(Platform::AmazonRds)));
        assert!(!of(Flavor::Mysql, "MySQL Community Server - GPL", None));
        assert!(!of(Flavor::Mysql, "(Google)", Some(Platform::GoogleCloudSql)));
    }

    #[test]
    fn a_login_learns_why_nobody_knows_of_a_trail() {
        use crate::reads::{session::Rec, testing};
        let asked = |flavor, value: &str| {
            let row = Rec::from_values(vec![("Variable_name", GENERAL_LOG.into()), ("Value", value.into())]);
            let mut conn = testing::Read::with(vec![Ok(vec![row])]);
            let mut coverage = Coverage::default();
            let probe = crate::reads::acquire::probe::fixture(flavor, true);
            let is_kept = testing::complete(read(&mut conn, &probe, &mut coverage));
            (is_kept, coverage.outcomes()[0].state)
        };
        assert_eq!(asked(Flavor::Mariadb, "OFF"), (Some(false), SourceState::Collected));
        assert_eq!(asked(Flavor::Mysql, "ON"), (Some(true), SourceState::Collected));
        assert_eq!(asked(Flavor::Mysql, "OFF"), (None, SourceState::Unavailable));
    }

    #[test]
    fn a_plugin_has_to_be_loaded_and_turned_on() {
        let kept = |variables: &[(&str, &str)]| {
            is_kept(&variables.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect())
        };
        let off = (GENERAL_LOG, "OFF");
        assert_eq!(kept(&[]), None);
        assert_eq!(kept(&[off]), Some(false), "no plugin");
        assert_eq!(kept(&[(GENERAL_LOG, "ON")]), Some(true));
        assert_eq!((kept(&[off, (MARIADB, "OFF")]), kept(&[off, (MARIADB, "ON")])), (Some(false), Some(true)));
        assert_eq!((kept(&[off, (AZURE, "OFF")]), kept(&[off, (AZURE, "ON")])), (Some(false), Some(true)));
        assert_eq!((kept(&[off, (POLICY, "NONE")]), kept(&[off, (POLICY, "LOGINS")])), (Some(false), Some(true)));
        assert_eq!(kept(&[off, (POLICY, "ALL"), (DISABLED, "ON")]), Some(false));
        assert_eq!(kept(&[off, (COMPONENT, "audit_filter.log")]), Some(true));
        assert_eq!(kept(&[off, (COMPONENT, "audit_filter.log"), (COMPONENT_DISABLED, "ON")]), Some(false));
    }
}
