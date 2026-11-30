//! Planner privilege isolation for PostgreSQL-wire engines (`EXPLAIN` evaluates reachable functions/operators).
use culprit_core::{Error, ErrorCode, Result};
use tokio_postgres::Client;

use crate::connect::map_error;
use crate::rows::tagged;

/// Culprit's own statements here: the catalog first and only, temporary objects last.
pub const CATALOG_PATH: &str = "SET LOCAL search_path = pg_catalog, pg_temp";

fn elevated_for(role: &str) -> String {
    format!(
        "(coalesce((SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication
                     FROM pg_catalog.pg_roles r WHERE r.rolname = {role}), true)
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles m
                      WHERE m.rolname <> {role}
                        AND m.rolname NOT IN ('pg_monitor', 'pg_read_all_stats', 'pg_read_all_settings', 'pg_stat_scan_tables')
                        AND pg_catalog.pg_has_role({role}, m.oid, 'MEMBER'))
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d
                      WHERE d.datname = pg_catalog.current_database() AND pg_catalog.pg_has_role({role}, d.datdba, 'MEMBER'))
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                      WHERE p.proowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = {role})
                        AND pg_catalog.has_function_privilege({role}, p.oid, 'EXECUTE')
                        AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
                        AND NOT coalesce(pg_catalog.has_function_privilege(
                              (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = 'pg_monitor'), p.oid, 'EXECUTE'), false)))"
    )
}

/// Whether the login can do more than read statistics, as a boolean SQL expression.
pub fn elevated_sql() -> String {
    format!("({} OR {})", elevated_for("current_user"), elevated_for("session_user"))
}

/// Run `sql` (one row) on [`CATALOG_PATH`], in a read-only transaction of its own.
pub async fn on_catalog(
    client: &Client,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<Option<tokio_postgres::Row>> {
    client
        .batch_execute(&format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH)))
        .await
        .map_err(map_error)?;
    let row = client.query_opt(tagged(sql).as_str(), params).await.map_err(map_error);
    let _ = client.batch_execute(&tagged("ROLLBACK")).await;
    row
}

/// The login's [`elevated_sql`], read on its own.
pub async fn elevated(client: &Client) -> Result<bool> {
    let row = on_catalog(client, &format!("SELECT {} AS elevated", elevated_sql()), &[]).await?;
    Ok(row.is_none_or(|r| r.try_get::<_, Option<bool>>("elevated").ok().flatten().unwrap_or(true)))
}

/// Catalog-only privilege observation over an owned native reader whose session policy is already established.
pub async fn elevated_read(reader: &mut impl crate::read::QueryRead) -> Result<bool> {
    let rows = reader.query(&format!("SELECT {} AS elevated", elevated_sql()), 2).await?;
    Ok(rows.first().is_none_or(|row| row.text("elevated").as_deref() != Some("f")))
}

/// Roles other than superusers and `session_user` that wrote functions or operators reachable by the planner.
pub async fn foreign_code(client: &mut impl crate::read::QueryRead) -> Result<Vec<String>> {
    let rows = crate::read::query(
        client,
        "SELECT DISTINCT r.rolname::text AS owner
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
          LIMIT 5",
    )
    .await?;
    Ok(rows.iter().filter_map(|r| r.text("owner")).collect())
}

pub fn withheld(owners: &[String]) -> Error {
    Error::new(
        ErrorCode::PermissionDenied,
        culprit_core::message!("provider.postgres.plans.withheld", owners = owners.join(", ")),
    )
    .with_hint(culprit_core::message!("provider.postgres.plans.monitoring_login"))
}

pub fn not_its_own() -> Error {
    Error::new(ErrorCode::PermissionDenied, culprit_core::message!("provider.postgres.plans.not_its_own"))
        .with_hint(culprit_core::message!("provider.postgres.plans.monitoring_login"))
}

pub fn own_statement_sql(relation: &str, id: &str) -> String {
    format!(
        "SELECT query FROM {relation} WHERE queryid={id} AND dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) AND pg_catalog.pg_get_userbyid(userid)=session_user AND current_user=session_user LIMIT 1"
    )
}

pub async fn session_is_own(client: &Client, pid: i32) -> Result<bool> {
    let row = on_catalog(
        client,
        "SELECT pg_catalog.pg_get_userbyid(usesysid) = session_user AS own FROM pg_catalog.pg_stat_activity WHERE pid = $1",
        &[&pid],
    )
    .await?;
    Ok(row.is_some_and(|r| r.try_get::<_, Option<bool>>("own").ok().flatten().unwrap_or(false)))
}

pub async fn begin(client: &mut impl crate::read::QueryRead, elevated: bool) -> Result<()> {
    client.batch_execute(&format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH))).await?;
    if elevated {
        let refused = match foreign_code(client).await {
            Ok(owners) if owners.is_empty() => None,
            Ok(owners) => Some(withheld(&owners)),
            Err(e) => Some(e),
        };
        if let Some(e) = refused {
            end(client).await;
            return Err(e);
        }
    }
    if let Err(e) = client.batch_execute("SET LOCAL search_path TO DEFAULT").await {
        end(client).await;
        return Err(e);
    }
    Ok(())
}

pub async fn end(client: &mut impl crate::read::QueryRead) {
    let _ = client.batch_execute("ROLLBACK").await;
    let _ = client.batch_execute("SELECT pg_catalog.pg_advisory_unlock_all()").await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn planning_transaction_dispatch_preserves_original_batches_tags_and_cleanup_order() {
        #[derive(Default)]
        struct Reader {
            calls: Vec<String>,
        }
        #[async_trait::async_trait]
        impl crate::read::QueryRead for Reader {
            async fn query(&mut self, sql: &str, _limit: usize) -> Result<Vec<crate::rows::Row>> {
                self.calls.push(sql.to_owned());
                Ok(vec![])
            }
        }
        let mut reader = Reader::default();
        begin(&mut reader, false).await.unwrap();
        end(&mut reader).await;
        assert_eq!(
            reader.calls,
            [
                format!("{}; {}", tagged("BEGIN READ ONLY"), tagged(CATALOG_PATH)),
                "SET LOCAL search_path TO DEFAULT".to_owned(),
                "ROLLBACK".to_owned(),
                "SELECT pg_catalog.pg_advisory_unlock_all()".to_owned(),
            ]
        );
    }

    #[test]
    fn refusals_in_english() {
        let hint =
            Some("Connect with a login that has only pg_monitor, and SELECT on the tables: it plans every statement.");
        let error = withheld(&["app_owner".into(), "etl".into()]);
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(
            error.message,
            "Not planned: functions or operators in this database belong to other roles (app_owner, etl), and the \
             planner runs the ones a statement reaches with this login's privileges, which go beyond reading statistics."
        );
        assert_eq!(error.hint.as_deref(), hint);
        let error = not_its_own();
        assert_eq!(
            error.message,
            "Not planned: another role ran this statement, and planning it runs the functions it reaches with this \
             login's privileges, which go beyond reading statistics."
        );
        assert_eq!(error.hint.as_deref(), hint);
    }
}
