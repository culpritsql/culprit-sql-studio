//! Whether the server records who changes rights and objects: with pgaudit, or by logging such statements.

use culprit_model::Result;
use culprit_protocol::text_query::{QueryRead, Row, query_one};

pub(crate) const MIN_VERSION: u32 = 90_500;

/// pg_settings has the settings of pgaudit only when it is loaded. Some roles or databases can have their own ones,
/// which other sessions don't see there.
pub(crate) const SQL: &str = r"SELECT
  (SELECT setting FROM pg_catalog.pg_settings WHERE name = 'log_statement') AS log_statement,
  (SELECT setting FROM pg_catalog.pg_settings WHERE name = 'pgaudit.log') AS pgaudit_log,
  (SELECT setting FROM pg_catalog.pg_settings WHERE name = 'pgaudit.role') AS pgaudit_role,
  EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting AS s CROSS JOIN LATERAL unnest(s.setconfig) AS c(setting)
           WHERE s.setdatabase IN (0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()))
             AND c.setting ~ '^(log_statement|pgaudit\.(log|role))=' AND c.setting !~ '=(none)?$') AS of_some_roles";

pub(crate) async fn read(reader: &mut impl QueryRead) -> Result<bool> {
    let row = query_one(reader, SQL).await?.ok_or_else(crate::reads::native::invalid)?;
    is_kept(&row)
}

fn is_kept(row: &Row) -> Result<bool> {
    let logged = row.text("log_statement").ok_or_else(crate::reads::native::invalid)?;
    let audits = |column| row.text(column).is_some_and(|value| !matches!(value.as_str(), "" | "none"));
    Ok(logged != "none" || audits("pgaudit_log") || audits("pgaudit_role") || row.flag("of_some_roles"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_keeps_a_trail_when_anything_records_its_changes() {
        let kept = |logged: Option<&str>, log: Option<&str>, role: Option<&str>, some: &str| {
            let fields = [("log_statement", logged), ("pgaudit_log", log), ("pgaudit_role", role)];
            let fields = fields.into_iter().chain([("of_some_roles", Some(some))]);
            is_kept(&Row::from_fields(fields.map(|(name, value)| (name.into(), value.map(Into::into))))).ok()
        };
        assert_eq!(kept(Some("none"), None, None, "f"), Some(false), "pgaudit isn't loaded");
        assert_eq!(kept(Some("none"), Some("none"), Some(""), "f"), Some(false), "it is loaded and records nothing");
        assert_eq!(kept(Some("ddl"), None, None, "f"), Some(true));
        assert_eq!(kept(Some("none"), Some("ddl, role"), Some(""), "f"), Some(true));
        assert_eq!(kept(Some("none"), Some("none"), Some("auditor"), "f"), Some(true));
        assert_eq!(kept(Some("none"), None, None, "t"), Some(true), "only some roles or databases are audited");
        assert_eq!(kept(None, None, None, "f"), None);
    }
}
