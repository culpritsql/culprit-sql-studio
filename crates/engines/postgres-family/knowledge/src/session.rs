//! Driver-neutral execution and EXPLAIN contracts. Session owners supply capabilities and wording.

pub use crate::read_sql::{GenericExplain, NativeRow};
use culprit_model::{Error, Profile, Result, i18n::ReportText, message};
use culprit_protocol::{
    CollectionStop,
    text_query::{ArrayParameter, QueryRead, Row, TimedQuery},
};
use std::time::Duration;

pub mod actions;
pub mod parts;
pub mod planner;

/// Without proof of an ordinary role, observation must use the stricter privilege path.
pub async fn elevated(reader: &mut dyn QueryRead) -> Result<bool> {
    let sql = format!("SELECT {} AS elevated", crate::elevated_sql());
    let rows = reader.query(&sql, 2).await?;
    Ok(!matches!(rows.as_slice(), [row] if row.value("elevated") == Some(Some("f"))))
}

/// The name of this login as a statement needs it.
pub async fn own_name(reader: &mut impl QueryRead, profile: &Profile) -> Result<String> {
    let rows = reader.query("SELECT CURRENT_USER::text AS login", 1).await?;
    let login = rows.first().and_then(|row| row.value("login").flatten()).unwrap_or_default();
    crate::quote_ident_for(profile, login).map_err(|_| CollectionStop::InvalidPage.error())
}

/// Whether a row of `pg_stat_activity` is a client's session that the server hides from this login: it says whose it is,
/// but not what it does. Its own workers have no login.
/// https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-STATS-VIEWS
pub const IS_HIDDEN: &str = "(backend_start IS NULL AND usesysid IS NOT NULL AND datid IS NOT NULL)";

/// Why a view of the live sessions lacks what `hidden` of them do, and the statement that changes it.
pub fn unseen_sessions(login: &str, hidden: u64) -> ReportText {
    message!("provider.postgres.sessions.unseen", login = login, right = "pg_read_all_stats", count = hidden).into()
}

/// Gives the server a shorter limit for the later statements of this session.
pub fn statement_limit_sql(most: Duration) -> String {
    format!("SELECT pg_catalog.set_config('statement_timeout', '{}ms', false) AS statement_timeout", most.as_millis())
}

/// For a read whose first statement may take longer than the others. From now on the server itself ends one that takes too
/// long, and the session goes on after it.
pub async fn limit_statements(reader: &mut impl TimedQuery, most: Duration) -> Result<()> {
    reader.query(&statement_limit_sql(most), 1).await?;
    reader.server_stops_after(most);
    Ok(())
}

/// Superusers and the current login are trusted. A malformed owner cannot establish an empty set.
pub async fn foreign_code(reader: &mut dyn QueryRead) -> Result<Vec<String>> {
    let rows = reader.query("SELECT DISTINCT r.rolname::text AS owner
           FROM (SELECT p.proowner AS owner, p.oid AS obj, 'pg_catalog.pg_proc'::pg_catalog.regclass AS class
                   FROM pg_catalog.pg_proc p
                  WHERE p.prorettype NOT IN ('pg_catalog.trigger'::pg_catalog.regtype, 'pg_catalog.event_trigger'::pg_catalog.regtype)
                 UNION ALL
                 SELECT o.oprowner, o.oid, 'pg_catalog.pg_operator'::pg_catalog.regclass FROM pg_catalog.pg_operator o) code
           JOIN pg_catalog.pg_roles r ON r.oid = code.owner
          WHERE NOT r.rolsuper AND r.rolname <> session_user
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                              JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
                              JOIN pg_catalog.pg_roles eo ON eo.oid = e.extowner
                             WHERE d.classid = code.class AND d.objid = code.obj AND d.deptype = 'e'
                               AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass
                               AND (eo.rolsuper OR eo.rolname = session_user))
          ORDER BY 1
          LIMIT 5",5).await?;
    owners(&rows)
}

fn owners(rows: &[Row]) -> Result<Vec<String>> {
    rows.iter()
        .map(|r| r.text("owner").filter(|name| !name.is_empty()).ok_or_else(|| CollectionStop::InvalidPage.error()))
        .collect()
}

/// Only a single matching backend is evidence that an elevated login owns the requested session.
pub async fn session_is_own(reader: &mut dyn QueryRead, pid: i32) -> Result<bool> {
    let rows=reader.query_array_rows(
        "SELECT pg_catalog.pg_get_userbyid(usesysid) = session_user AS own FROM pg_catalog.pg_stat_activity WHERE pid = ($1::bigint[])[1]",
        ArrayParameter::Signed(vec![i64::from(pid)]),2
    ).await?;
    Ok(matches!(rows.as_slice(), [row] if row.value("own")==Some(Some("t"))))
}

pub fn withheld(owners: &[String]) -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.withheld", owners = owners.join(", ")))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

pub fn not_its_own() -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.not_its_own"))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

/// These errors end their session, or say that there was none. The classes 08 and 28 (connection and login) do too.
/// A canceled statement (57014) isn't refused either: it ran out of time, or somebody stopped it. The session goes on only if
/// the server ended the statement at its own limit, and only the driver knows that.
/// <https://www.postgresql.org/docs/18/errcodes-appendix.html>
const ENDS_THE_SESSION: [&str; 9] = ["25P03", "25P04", "53300", "57014", "57P01", "57P02", "57P03", "57P04", "57P05"];

/// Whether the server answered one statement with this error and takes the next one on the same session.
pub fn refused_only_this_statement(error: &Error) -> bool {
    let code = error.diagnostic().and_then(culprit_model::error::ErrorDiagnostic::native_code);
    code.map(|code| code.to_string()).is_some_and(|code| {
        !code.starts_with("08") && !code.starts_with("28") && !ENDS_THE_SESSION.contains(&code.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_costs_one_statement_and_an_ended_session_costs_all() {
        use culprit_model::{
            ErrorCode,
            error::{DatabaseCode, DatabaseFailure},
        };
        let answered =
            |code| Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state(code));
        for code in ["42501", "55P03", "42P01", "XX000", "25006", "40001"] {
            assert!(refused_only_this_statement(&answered(code)), "{code}");
        }
        for code in ENDS_THE_SESSION.into_iter().chain(["08006", "28000"]) {
            assert!(!refused_only_this_statement(&answered(code)), "{code}");
        }
        // The server didn't say it.
        assert!(!refused_only_this_statement(&Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, None)));
        assert!(!refused_only_this_statement(&Error::new(ErrorCode::PermissionDenied, "fixture")));
    }
    #[test]
    fn foreign_owners_are_never_silently_discarded() {
        let owner = |value: Option<&str>| Row::from_fields([("owner".into(), value.map(str::to_owned))]);
        assert_eq!(owners(&[owner(Some("analyst"))]).unwrap(), ["analyst"]);
        assert!(owners(&[]).unwrap().is_empty());
        for malformed in [Row::from_fields([]), owner(None), owner(Some(""))] {
            assert!(owners(&[malformed]).is_err());
        }
    }
}
