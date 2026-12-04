//! Counter and definition rows use the same source identity and independent SQL projections.

use culprit_model::{Counter, dialect::GrammarProfile};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementIdentity {
    pub database_oid: u32,
    pub user_oid: u32,
    pub query_id: i64,
    pub top_level: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementCounters {
    pub identity: StatementIdentity,
    pub calls: Counter,
    pub total_time_ms: Option<f64>,
    pub rows: Option<Counter>,
    pub shared_blocks_hit: Option<Counter>,
    pub shared_blocks_read: Option<Counter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementDefinition {
    pub identity: StatementIdentity,
    pub text: Option<String>,
    pub text_bytes: Option<Counter>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Counters,
    Definitions { max_sql_bytes: u32 },
}

#[derive(Clone, Copy)]
pub struct StatementLayout {
    pub execution_time_columns: bool,
    pub top_level: bool,
}

impl StatementLayout {
    /// The provider has already proved that the function belongs to the installed extension.
    pub fn query(
        self,
        grammar: &GrammarProfile,
        extension_schema: &str,
        database_oid: u32,
        restricted_user_oid: Option<u32>,
        selection: Selection,
        limit: u32,
    ) -> String {
        let schema = grammar.quote_strict(extension_schema);
        let top_level = if self.top_level { "s.toplevel" } else { "NULL::boolean" };
        let role = restricted_user_oid.map(|id| format!(" AND s.userid={id}")).unwrap_or_default();
        let show_text = matches!(selection, Selection::Definitions { .. });
        let projection = match selection {
            Selection::Counters => {
                let elapsed = if self.execution_time_columns { "total_exec_time" } else { "total_time" };
                format!(
                    "s.calls::text,s.{elapsed}::float8 AS total_time_ms,s.rows::text,s.shared_blks_hit::text AS shared_blocks_hit,s.shared_blks_read::text AS shared_blocks_read"
                )
            }
            Selection::Definitions { max_sql_bytes } => {
                let max_sql_bytes = max_sql_bytes.min(culprit_protocol::CollectionBudget::upper_limits().max_sql_bytes);
                format!(
                    "CASE WHEN octet_length(s.query)<={max_sql_bytes} THEN s.query END AS text,octet_length(s.query)::text AS text_bytes"
                )
            }
        };
        let limit = crate::session::bounded_rows(limit);
        format!(
            "SELECT s.dbid::text AS database_oid,s.userid::text AS user_oid,s.queryid::text AS query_id,
            {top_level} AS top_level,{projection} FROM {schema}.pg_stat_statements({show_text}) s
            WHERE s.dbid={database_oid}{role} LIMIT {limit}"
        )
    }
}
