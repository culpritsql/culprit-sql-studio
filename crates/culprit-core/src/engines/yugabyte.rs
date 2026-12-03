//! YugabyteDB: PostgreSQL's SQL grammar over DocDB's distributed LSM storage.
use super::*;
use crate::dialect::{IndexKeys, NewIndex, included, unique};

pub(super) mod portable;
pub use portable::session_target;

pub(super) struct Yugabyte;

/// Native TServer identity shared by YSQL read contexts and statement-counter qualification. This is a member
/// identifier, not a process generation, database identity or proof of cluster-wide visibility.
pub fn node_member(node: &str) -> Option<crate::telemetry::SharedResourceIdentity> {
    use crate::telemetry::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    (node.len() == 32
        && node.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && node.bytes().any(|byte| byte != b'0'))
    .then(|| SharedResourceIdentity {
        engine: Engine::Yugabyte,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("yugabyte-tserver-uuid"),
        native: NativeIdentity::new(node),
    })
}

impl NativeEngineSpec for Yugabyte {
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_RESOURCE_DETAILS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => &[],
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(super::postgres::EDITOR_CATALOG)
    }

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Unavailable,
            empty_message: key!("view.dashboard.replication.yugabyte"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable {
            explanation: key!("view.dashboard.waits.yugabyte"),
            source: Some(crate::source_id::DOCDB_ACTIVITY_HISTORY),
        }
    }

    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        super::postgres::postgres_wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        true
    }

    fn statement_counter_member(
        &self,
        identity: &crate::telemetry::NativeQueryIdentity,
    ) -> Option<crate::telemetry::SharedResourceIdentity> {
        fn oid(value: &str) -> bool {
            value.parse::<u32>().ok().is_some_and(|number| number > 0 && number.to_string() == value)
        }
        if !identity.is_valid()
            || !identity.query_id.parse::<i64>().ok().is_some_and(|value| value.to_string() == identity.query_id)
            || !identity.qualifiers.get("database_oid").is_some_and(|value| oid(value))
            || !identity.qualifiers.get("userid").is_some_and(|value| oid(value))
            || identity.qualifiers.get("toplevel").is_some_and(|value| !matches!(value.as_str(), "true" | "false"))
        {
            return None;
        }
        node_member(identity.qualifiers.get("node")?)
    }

    #[cfg(feature = "telemetry")]
    fn statement_retries(
        &self,
        source: &str,
        sample: &crate::telemetry::StatementCounterSample,
    ) -> Option<crate::statement_work_report::StatementRetryCounts> {
        use crate::telemetry::{RuntimeMetricKey, RuntimeMetricUnit};
        if !sample.is_valid()
            || source != "ysql-node-pg-stat-statements"
            || sample.scope != crate::MeasurementScope::Node
            || sample.member.as_ref()? != &self.statement_counter_member(&sample.identity)?
        {
            return None;
        }
        let count = |name: &str| {
            let point = sample.totals.iter().find(|counter| {
                matches!(&counter.key, RuntimeMetricKey::Native(native) if native == name)
                    && counter.unit == RuntimeMetricUnit::Count
            })?;
            point.total.integer().map(|value| value.to_string())
        };
        crate::statement_work_report::StatementRetryCounts::recorded(
            count("ysql.total_retries"),
            count("ysql.conflict_retries"),
            count("ysql.read_restart_retries"),
        )
    }

    #[cfg(feature = "telemetry")]
    fn query_retries(
        &self,
        query: &crate::QueryStat,
    ) -> Option<(crate::telemetry::SharedResourceIdentity, crate::statement_work_report::StatementRetryCounts)> {
        let identity = query.native_identity.as_ref()?;
        let member = self.statement_counter_member(identity)?;
        if query.id != identity.query_id {
            return None;
        }
        let costs = query.costs.as_ref()?.docdb.as_ref()?;
        let count = |value: Option<f64>| {
            let value = value?;
            (value.fract() == 0.0 && (0.0..(1u64 << 53) as f64).contains(&value)).then(|| (value as u64).to_string())
        };
        let counts = crate::statement_work_report::StatementRetryCounts::recorded(
            count(costs.retries),
            count(costs.conflict_retries),
            count(costs.read_restarts),
        )?;
        Some((member, counts))
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.yugabyte", index = &change.index.name));
        }
        change.restore(None, t!("common.bring_back.yugabyte", index = &change.index.name))
    }

    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        _snapshot: &crate::Snapshot,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        vec![t!("view.waits.note.yugabyte")]
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_primary_key_columns(&self, pk: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
        ysql_native_keys(pk, quote)
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_table_suffix(&self, table: &crate::TableStat) -> String {
        let Some(native) = table.storage.as_ref().and_then(|s| s.docdb.as_ref()) else {
            return String::new();
        };
        let split = if !native.colocated && native.hash_key_columns.unwrap_or(0) > 0 && native.tablets.unwrap_or(0) > 1
        {
            format!(" SPLIT INTO {} TABLETS", native.tablets.unwrap_or(0))
        } else {
            String::new()
        };
        format!(" WITH (colocation = {}){split}", if native.colocated { "true" } else { "false" })
    }

    #[cfg(feature = "telemetry")]
    fn table_ddl_leading_note(&self, table: &crate::TableStat) -> Option<crate::i18n::Message> {
        table.storage.as_ref().and_then(|s| s.docdb.as_ref()).map(|_| crate::message!("ui.schema_model.logical_ysql"))
    }
}

#[cfg(feature = "telemetry")]
fn ysql_native_keys(index: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
    let bare_column = |column: &str| {
        crate::model::strip_direction(column)
            .trim_end_matches(|c: char| c.is_ascii_whitespace())
            .strip_suffix(" ASC")
            .or_else(|| crate::model::strip_direction(column).strip_suffix(" asc"))
            .unwrap_or_else(|| crate::model::strip_direction(column))
            .replace(['[', ']', '"', '`'], "")
            .to_ascii_lowercase()
    };
    let hashes = index.docdb.as_ref().map(|d| d.hash_columns.as_slice()).unwrap_or(&[]);
    let mut parts = Vec::new();
    if hashes.len() == 1 {
        parts.push(format!("{} HASH", quote(&hashes[0])));
    } else if hashes.len() > 1 {
        let group = hashes.iter().map(|h| quote(h)).collect::<Vec<_>>().join(", ");
        parts.push(format!("({group}) HASH"));
    }
    for col in &index.columns {
        let col_bare = bare_column(col);
        if hashes.iter().any(|h| bare_column(h) == col_bare) {
            continue;
        }
        let (name, desc) = crate::dialect::strip_asc_desc(col);
        parts.push(format!("{} {}", quote(name), if desc { "DESC" } else { "ASC" }));
    }
    parts.join(", ")
}

impl Dialect for Yugabyte {
    fn quote(&self, name: &str) -> String {
        pg_identifiers::quote(name, pg_identifiers::YSQL)
    }
    fn create_index_with_keys(&self, index: &NewIndex, key_source: IndexKeys<'_>) -> Option<String> {
        // A bare first key defaults to HASH outside enhanced compatibility mode, and cannot serve a range filter.
        let keys = key_source.render(self, index, true);
        let mut sql =
            format!("CREATE {}INDEX {}\n    ON {} ({keys})", unique(index), self.quote(index.name), index.target);
        let include = included(self, index);
        if !include.is_empty() {
            sql.push_str(&format!("\n    INCLUDE ({})", include.join(", ")));
        }
        if let Some(filter) = index.filter {
            sql.push_str(&format!("\n    WHERE {filter}"));
        }
        sql.push(';');
        Some(sql)
    }
    fn drop_index(&self, schema: &str, _: &str, name: &str) -> String {
        format!("DROP INDEX {};", self.qualified(&[schema, name]))
    }
    fn refresh_statistics(&self, target: &str) -> Option<String> {
        Some(format!("ANALYZE {target};"))
    }
    fn end_session(&self, session: &str) -> Option<String> {
        let (node, pid, started) = session_target(session).ok()?;
        Some(format!(
            "SELECT pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a\nWHERE a.pid = {pid} AND a.datname = pg_catalog.current_database()\n  AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()\n  AND COALESCE(a.application_name, '') <> 'culprit' AND a.backend_start = '{}'::timestamptz\n  AND pg_catalog.replace(pg_catalog.yb_get_local_tserver_uuid()::text, '-', '') = '{}';",
            started.replace('\'', "''"),
            node
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_identity_validation_keeps_native_scope_and_rejects_malformed_targets() {
        let roster = crate::builtin_roster();
        let yugabyte_profile = crate::test_support::engine(&roster, &Engine::Yugabyte).spec();
        let node = "3d2d9e10-555b-4ae2-a683-a8402505e416";
        for started in ["2026-10-23T21:00:00.123456Z", "2026-10-23T21:00:00+03:00", "2026-10-23 21:00:00.123456+00"] {
            let id = format!("{node}/42/{started}");
            assert!(yugabyte_profile.validate_session_id(&id).is_ok());
            let (parsed, pid, at) = session_target(&id).unwrap();
            assert_eq!(parsed, node.replace('-', ""));
            assert_eq!(pid, 42);
            assert_eq!(at, started);
            for other in [Engine::Postgres, Engine::Mssql, Engine::Mysql] {
                assert!(crate::test_support::engine(&roster, &other).spec().validate_session_id(&id).is_err());
                assert!(crate::test_support::engine(&roster, &other).spec().validate_session_id("42").is_ok());
            }
        }
        for id in [
            "42".to_string(),
            format!("{node}/0/2026-10-23T21:00:00Z"),
            format!("{node}/-1/2026-10-23T21:00:00Z"),
            format!("{node}/2147483648/2026-10-23T21:00:00Z"),
            format!("{node}/42/2026-02-31T21:00:00Z"),
            format!("{node}/42/2026-10-23T21:00:00Z/extra"),
            format!("{node}/42/2026-10-23T21:00:00Z'; SELECT 1;--"),
            "x/42/2026-10-23T21:00:00Z".into(),
            "x/".repeat(1000),
        ] {
            assert!(yugabyte_profile.validate_session_id(&id).is_err(), "{id}");
            assert!(Yugabyte.end_session(&id).is_none());
        }
    }
    #[test]
    fn indexes_preserve_range_access_and_session_actions_require_node_identity() {
        let keys = vec!["created_at".into(), "id DESC".into()];
        let sql = Yugabyte
            .create_index(&NewIndex {
                target: "public.orders",
                unique: false,
                name: "by_time",
                keys: &keys,
                include: &[],
                filter: None,
                online: crate::Online::Unknown,
            })
            .unwrap();
        assert!(sql.contains("(created_at ASC, id DESC)"));
        assert!(!sql.contains("CONCURRENTLY"));
        assert!(Yugabyte.end_session("42").is_none());
        let sql = Yugabyte.end_session("3d2d9e10-555b-4ae2-a683-a8402505e416/42/2026-10-23T21:00:00Z").unwrap();
        assert!(
            sql.contains("yb_get_local_tserver_uuid")
                && sql.contains("backend_start")
                && sql.contains("client backend")
        );
    }
}
