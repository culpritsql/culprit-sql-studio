//! The requests that run now, for the poll and for a question about one of them.
use super::{
    Reach,
    declaration::{ScanRead, Statement},
};
use culprit_model::{Capability, catalog_key};
use culprit_protocol::activity::MOST_SESSIONS;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// It has the name of the list for a screen, because both show the same table.
pub struct Activity;

impl ScanRead for Activity {
    const RECIPE: Statement = Statement {
        source: "system.processes",
        words: Some(catalog_key!("provider.clickhouse.live")),
        delivers: &[Capability::Sessions],
        right: "SELECT ON system.processes",
        sql: &[include_str!("sql/current_work.sql")],
        max_rows: MOST_SESSIONS,
        reach: Reach::STATE,
    };
    type Sent = ProcessRow;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ProcessRow {
    pub node: String,
    pub user: String,
    pub query_id: String,
    pub database: String,
    /// The server's time now less `elapsed_us`. The two are read a moment apart, so two polls of one request can differ by a
    /// few hundredths of a second.
    pub started_us: i64,
    pub elapsed_us: i64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_bytes: Option<u64>,
    pub cpu_us: Option<u64>,
    pub slept_us: Option<u64>,
    /// The first word of the query, if it names work on the storage itself. Empty for any other.
    pub maintenance: String,
    /// What the client calls itself.
    pub application: String,
    pub host: String,
    /// Empty if it's too long.
    pub statement: String,
    pub statement_complete: u8,
}
