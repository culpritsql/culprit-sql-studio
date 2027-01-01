//! YugabyteDB YSQL session identity, capability probes and configured global-view discovery.

use std::collections::BTreeSet;

use culprit_model::{Capability, Error, ErrorCode, Result, ServerInfo, i18n::Message, message, t};
use culprit_protocol::{CollectionStop, GenericExplain, NativeRow};

use crate::activity::node_id;
use crate::family::generic_explain_mode;
use crate::own_node::OwnNode;

pub const ALL_STATS: &str = "(EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) OR pg_has_role(current_user,'pg_read_all_stats','USAGE'))";

// Capability, not a server-version heuristic: an older extension can retain temporary blocks without this view.
// Only the extension-owned native C function/view with access for this login can supply reset evidence.
const STATEMENT_INFO: &str = "EXISTS(
    SELECT 1 FROM pg_catalog.pg_extension e
    JOIN pg_catalog.pg_class c ON c.relnamespace=e.extnamespace AND c.relname='pg_stat_statements_info' AND c.relkind='v'
    JOIN pg_catalog.pg_depend cd ON cd.classid='pg_catalog.pg_class'::regclass AND cd.objid=c.oid
      AND cd.refclassid='pg_catalog.pg_extension'::regclass AND cd.refobjid=e.oid AND cd.deptype='e'
    JOIN pg_catalog.pg_roles cr ON cr.oid=c.relowner AND cr.rolsuper
    JOIN pg_catalog.pg_proc p ON p.pronamespace=e.extnamespace AND p.proname='pg_stat_statements_info'
      AND p.pronargs=0 AND NOT p.prosecdef
    JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname='c'
    JOIN pg_catalog.pg_depend pd ON pd.classid='pg_catalog.pg_proc'::regclass AND pd.objid=p.oid
      AND pd.refclassid='pg_catalog.pg_extension'::regclass AND pd.refobjid=e.oid AND pd.deptype='e'
    JOIN pg_catalog.pg_roles pr ON pr.oid=p.proowner AND pr.rolsuper
    JOIN pg_catalog.pg_rewrite r ON r.ev_class=c.oid
    JOIN pg_catalog.pg_depend rd ON rd.classid='pg_catalog.pg_rewrite'::regclass AND rd.objid=r.oid
      AND rd.refclassid='pg_catalog.pg_proc'::regclass AND rd.refobjid=p.oid
    WHERE e.extname='pg_stat_statements'
      AND pg_catalog.has_schema_privilege(e.extnamespace,'USAGE')
      AND pg_catalog.has_table_privilege(c.oid,'SELECT')
      AND pg_catalog.has_function_privilege(p.oid,'EXECUTE'))";

/// Two servers don't start in the same microsecond, and a node has another start after a restart.
pub fn started_sql() -> String {
    format!("SELECT {} AS started", timestamp("pg_postmaster_start_time()"))
}
/// Each read of `pg_stat_activity` measures the memory of every session on the node, unless the reading session has this
/// off. Culprit reads nothing about that memory. This changes the setting for our own session and for nobody else: every
/// login may do that (`context` says so), and YugabyteDB's connection manager gives another client of the same server
/// process its own value back. A server that doesn't know the setting, or keeps it for administrators, has no row here, so
/// nothing changes and nothing fails.
///
/// An interactive session runs this with the search path of its database, so it has no operator that another schema could
/// replace.
/// https://docs.yugabyte.com/stable/reference/configuration/all-flags-yb-tserver/#ysql-yb-enable-memory-tracking
pub const LEAVE_MEMORY_UNMEASURED: &str = "SELECT 1 FROM pg_catalog.pg_settings AS s WHERE CASE \
    WHEN pg_catalog.texteq(s.name,'yb_enable_memory_tracking') AND pg_catalog.texteq(s.context,'user') \
    THEN pg_catalog.set_config(s.name,'off',false) IS NULL ELSE false END";
pub const BACKEND_PID_SQL: &str = "SELECT pg_catalog.pg_backend_pid()::text AS backend";
pub const BACKEND_TYPE_SQL: &str =
    "SELECT backend_type FROM pg_catalog.pg_stat_activity WHERE pid=pg_catalog.pg_backend_pid()";
pub const SERVER_NODES_SQL: &str = "SELECT uuid::text AS node FROM yb_servers()";
pub const MAX_FANOUT_NODES: usize = 16;

/// Bound `$1::text[]` carries `[base_relation_name]`.
pub const CONFIGURED_GLOBAL_VIEW_SQL: &str = "SELECT n.nspname::text AS schema,c.relname::text AS name FROM pg_class c
    JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_foreign_table f ON f.ftrelid=c.oid
    JOIN pg_foreign_server s ON s.oid=f.ftserver JOIN pg_roles r ON r.oid=c.relowner
    WHERE c.relname=('gv$' || ($1::text[])[1]) AND s.srvname='yb_global_views_server' AND r.rolsuper
    ORDER BY n.nspname LIMIT 1";

pub fn timestamp(expression: &str) -> String {
    format!("to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

pub fn require_all_stats_sql() -> String {
    format!("SELECT {ALL_STATS} AS allowed")
}

/// One more than so many nodes, always the same ones.
pub fn nodes_sql(most: usize) -> String {
    format!("SELECT uuid::text AS node FROM pg_catalog.yb_servers() ORDER BY uuid LIMIT {}", most + 1)
}

/// Older releases have a session history with fewer columns.
fn history_has(columns: &[&str]) -> String {
    format!(
        "(SELECT count(*)={} FROM pg_catalog.pg_attribute
            WHERE attrelid=pg_catalog.to_regclass('pg_catalog.yb_active_session_history')
            AND attname IN ('{}') AND attnum>0 AND NOT attisdropped)",
        columns.len(),
        columns.join("','")
    )
}

/// Which server this is, and what our login may see there.
fn identity_columns() -> String {
    format!(
        "version() AS version, current_setting('server_version_num') AS compatibility,
        current_database() AS database, (SELECT oid::text FROM pg_database WHERE datname=current_database()) AS oid,
        {} AS now, {} AS started,
        (SELECT oid::text FROM pg_roles WHERE rolname=current_user) AS role_oid,
        {ALL_STATS} AS all_stats",
        timestamp("clock_timestamp()"),
        timestamp("pg_postmaster_start_time()"),
    )
}

/// All that a poll of the sessions or a list has to know about its server, in one question. The probe also asks which views
/// and extensions there are. In a new session, and such a read always has a new one, that costs more than the read itself,
/// because each catalog is read for the first time.
pub fn identity_sql(node: OwnNode) -> String {
    format!(
        "SELECT {}, {}::text AS node, pg_catalog.pg_backend_pid()::text AS backend",
        identity_columns(),
        node.measured()
    )
}

/// The initial probe is deliberately independent of all PostgreSQL/DocDB size and heap APIs.
pub fn probe_sql() -> String {
    format!("SELECT {}, {}", identity_columns(), instrument_columns())
}

/// The second half of the probe, for a read of the statements that has asked [`identity_sql`] before. A node with a lot to do
/// answers two short questions sooner than one long one.
pub fn instruments_sql() -> String {
    format!("SELECT {}", instrument_columns())
}

/// Which of the instruments that Culprit reads the server has.
fn instrument_columns() -> String {
    format!(
        "current_setting('yb_enable_global_views',true) AS global_views,
        (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
          WHERE e.extname='pg_stat_statements') AS statement_schema,
        {STATEMENT_INFO} AS statement_info,
        {} AS ash_request_ids,{} AS ash_sessions,
        to_regclass('pg_catalog.\"gv$pg_stat_statements\"') IS NOT NULL AS cluster_statements,
        current_setting('yb_enable_pg_stat_statements_docdb_metrics',true) AS metrics,
        current_setting('yb_enable_pg_stat_statements_rpc_stats',true) AS rpc_metrics",
        history_has(&["root_request_id", "top_level_node_id"]),
        history_has(&["pid"])
    )
}

/// Whether there is a view of all nodes' samples, whether this session shows it already, and whether the login may turn it
/// on. The server writes each refused attempt into its log, so nobody tries without the right.
pub const MAY_ASK_ALL_NODES_SQL: &str = "SELECT pg_catalog.to_regclass('pg_catalog.\"gv$yb_active_session_history\"') IS NOT NULL AS has_view, \
    COALESCE(pg_catalog.current_setting('yb_enable_global_views',true),'')='on' AS is_on, \
    pg_catalog.has_parameter_privilege('yb_enable_global_views','SET') AS may_set";
/// The first release line whose PostgreSQL has rights for a single setting. Older ones have no view of all nodes' samples.
const HAS_RIGHTS_FOR_SETTINGS: u32 = 150_000;

pub fn may_ask_all_nodes_sql(compatibility: u32) -> Option<&'static str> {
    (compatibility >= HAS_RIGHTS_FOR_SETTINGS).then_some(MAY_ASK_ALL_NODES_SQL)
}

/// For this session alone.
pub fn show_all_nodes_sql(on: bool) -> String {
    format!(
        "SELECT pg_catalog.set_config('yb_enable_global_views','{}',false) AS all_nodes",
        if on { "on" } else { "off" }
    )
}

pub fn actual_plan(statement: &str) -> String {
    crate::family::session::planner::actual(statement, "DIST")
}

pub fn generic_plan(version: u32) -> Result<GenericExplain> {
    generic_explain_mode(version).ok_or_else(|| {
        Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
            .with_hint(t!("provider.pgwire.error.generic_old_version_hint"))
    })
}

/// What a sample of the session history says about the request that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AshRequests {
    Unknown,
    Named,
    /// It also says which process runs it.
    WithSession,
}

/// Which server answered, and when.
#[derive(Clone)]
pub struct Identity {
    pub now: String,
    pub started: Option<String>,
    pub version: String,
    pub compatibility: u32,
    pub database: String,
    pub oid: u32,
    /// The login, if it sees only its own work.
    pub statement_role: Option<u32>,
}

impl Identity {
    pub fn own_node(&self) -> OwnNode {
        OwnNode::of(&self.version)
    }
}

/// The server, and which of the instruments that Culprit reads it has.
#[derive(Clone)]
pub struct Probe {
    pub identity: Identity,
    pub node: Option<String>,
    pub cluster: bool,
    /// The login has switched on the views of the whole cluster.
    pub global: bool,
    /// An older release has no such views.
    pub has_global_views: bool,
    pub statements: bool,
    pub statement_schema: Option<String>,
    pub statement_info: bool,
    pub metrics: bool,
    pub rpc_metrics: bool,
    pub ash_requests: AshRequests,
}

/// What a read knows about its server.
pub trait KnownServer: std::borrow::Borrow<Identity> {
    /// Whether our login still sees as much there as before.
    fn sees_the_same(&self, other: &Self) -> bool;
}

impl KnownServer for Identity {
    fn sees_the_same(&self, other: &Self) -> bool {
        self.statement_role == other.statement_role
    }
}

impl KnownServer for Probe {
    fn sees_the_same(&self, other: &Self) -> bool {
        self.same_instruments(other) && self.ash_requests == other.ash_requests && self.global == other.global
    }
}

impl std::borrow::Borrow<Identity> for Probe {
    fn borrow(&self) -> &Identity {
        &self.identity
    }
}

impl std::ops::Deref for Probe {
    type Target = Identity;
    fn deref(&self) -> &Identity {
        &self.identity
    }
}

impl Probe {
    /// What the counters of the statements depend on.
    pub fn same_instruments(&self, other: &Self) -> bool {
        self.identity.sees_the_same(&other.identity)
            && self.statement_schema == other.statement_schema
            && self.statement_info == other.statement_info
            && self.metrics == other.metrics
            && self.rpc_metrics == other.rpc_metrics
    }

    /// The node that the interactive reads are about, or `None` if they read the whole cluster.
    pub fn only_node(&self) -> Option<OwnNode> {
        (!self.global).then(|| self.own_node())
    }

    /// What a read of one node adds if nobody can switch on the others.
    pub fn no_global_views(&self) -> Option<Message> {
        (!self.has_global_views).then(|| message!("provider.yugabyte.coverage.no_global_views"))
    }

    pub fn server(&self) -> ServerInfo {
        ServerInfo {
            engine: culprit_yugabyte_portable::ID,
            product: crate::family::yugabyte_product_label(&self.version, self.compatibility),
            version: self.version.clone(),
            edition: None,
            cloud: None,
            platform: None,
            database: self.database.clone(),
            database_size_bytes: None,
            started_at: self.started.clone(),
            read_only_session: true,
            capabilities: vec![Capability::TableStats, Capability::Statistics],
            missing: vec![],
        }
    }
}

fn flag(row: &impl NativeRow, name: &str) -> bool {
    matches!(row.value(name).flatten(), Some("t" | "true" | "on" | "1"))
}

fn text(row: &impl NativeRow, name: &str) -> Option<String> {
    row.value(name).flatten().map(str::to_owned)
}

fn string(row: &impl NativeRow, name: &str) -> String {
    text(row, name).unwrap_or_default()
}

pub fn decode_identity(row: &impl NativeRow) -> Result<Identity> {
    let raw_version = string(row, "version");
    let version = crate::family::require_member(crate::family::FamilyMember::Yugabyte, &raw_version)?
        .expect("YugabyteDB classification yields a version")
        .to_string();
    Ok(Identity {
        now: string(row, "now"),
        started: text(row, "started"),
        version,
        compatibility: string(row, "compatibility")
            .parse()
            .map_err(|_| Error::invalid(t!("provider.yugabyte.error.invalid_compatibility")))?,
        database: string(row, "database"),
        oid: string(row, "oid").parse().map_err(|_| Error::invalid(t!("provider.yugabyte.error.invalid_oid")))?,
        statement_role: if flag(row, "all_stats") {
            None
        } else {
            Some(string(row, "role_oid").parse().map_err(|_| Error::invalid(t!("provider.yugabyte.error.no_role")))?)
        },
    })
}

pub fn decode_probe(row: &impl NativeRow, node: Option<String>) -> Result<Probe> {
    decode_instruments(row, decode_identity(row)?, node)
}

pub fn decode_instruments(row: &impl NativeRow, identity: Identity, node: Option<String>) -> Result<Probe> {
    let statement_info = decode_statement_info(row)?;
    let statement_schema = text(row, "statement_schema");
    let global = flag(row, "global_views");
    Ok(Probe {
        ash_requests: match (flag(row, "ash_request_ids"), flag(row, "ash_sessions")) {
            (false, _) => AshRequests::Unknown,
            (true, false) => AshRequests::Named,
            (true, true) => AshRequests::WithSession,
        },
        identity,
        node,
        cluster: global && flag(row, "cluster_statements"),
        global,
        has_global_views: row.value("global_views").flatten().is_some(),
        statements: statement_schema.is_some(),
        statement_schema,
        statement_info,
        metrics: flag(row, "metrics"),
        rpc_metrics: flag(row, "rpc_metrics"),
    })
}

pub fn decode_statement_info(row: &impl NativeRow) -> Result<bool> {
    match row.value("statement_info") {
        Some(Some("t" | "true")) => Ok(true),
        Some(Some("f" | "false")) => Ok(false),
        _ => Err(Error::invalid(t!("collection.invalid_source"))),
    }
}

pub fn decode_local_node(row: &impl NativeRow) -> Option<String> {
    node_id(&string(row, "node"))
}

pub fn decode_backend_pid(row: &impl NativeRow) -> Result<u64> {
    let backend: u64 = crate::row::Columns(row).required("backend")?;
    if backend == 0 {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(backend)
}

pub fn decode_is_client_backend(row: Option<&impl NativeRow>) -> bool {
    row.and_then(|row| text(row, "backend_type")).as_deref() == Some("client backend")
}

pub fn decode_configured_global_view(row: &impl NativeRow) -> (String, String) {
    (string(row, "schema"), string(row, "name"))
}

pub fn decode_nodes(rows: &[impl NativeRow]) -> Option<BTreeSet<String>> {
    rows.iter()
        .map(|row| node_id(&string(row, "node")))
        .collect::<Option<BTreeSet<_>>>()
        .filter(|ids| !ids.is_empty() && ids.len() == rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_sql_keeps_extension_ownership_and_access_guards() {
        let sql = probe_sql();
        for guard in [
            "cd.refobjid=e.oid AND cd.deptype='e'",
            "pd.refobjid=e.oid AND pd.deptype='e'",
            "rd.refclassid='pg_catalog.pg_proc'::regclass AND rd.refobjid=p.oid",
            "cr.rolsuper",
            "pr.rolsuper",
            "p.pronargs=0 AND NOT p.prosecdef",
            "l.lanname='c'",
            "has_schema_privilege(e.extnamespace,'USAGE')",
            "has_table_privilege(c.oid,'SELECT')",
            "has_function_privilege(p.oid,'EXECUTE')",
        ] {
            assert!(sql.contains(guard), "missing guard {guard}");
        }
        assert!(CONFIGURED_GLOBAL_VIEW_SQL.contains("($1::text[])[1]"));
        assert!(nodes_sql(MAX_FANOUT_NODES).ends_with("LIMIT 17"));
    }

    #[test]
    fn generic_plan_follows_compatibility_version_boundaries() {
        assert!(generic_plan(110_002).is_err());
        assert_eq!(generic_plan(120_000).unwrap(), GenericExplain::PreparedFallback);
        assert_eq!(generic_plan(150_002).unwrap(), GenericExplain::PreparedFallback);
        assert_eq!(generic_plan(160_000).unwrap(), GenericExplain::Native);
    }
}
