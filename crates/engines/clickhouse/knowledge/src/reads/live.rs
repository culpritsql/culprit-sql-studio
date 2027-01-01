//! What runs now, for a screen.
use super::{
    DeclaredRead, Identity, Reach, Session,
    declaration::{ScanRead, Statement},
    instant, invalid_response, query_rows,
};
use culprit_model::{Capability, Result, catalog_key, i18n::ReportText, message};
use culprit_protocol::activity::MOST_SESSIONS;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct LiveProcesses;

impl ScanRead for LiveProcesses {
    const RECIPE: Statement = Statement {
        source: "system.processes",
        words: Some(catalog_key!("provider.clickhouse.live")),
        delivers: &[Capability::Sessions],
        right: "SELECT ON system.processes",
        sql: &[include_str!("sql/live.sql")],
        max_rows: MOST_SESSIONS,
        reach: Reach::STATE,
    };
    type Sent = LiveProcessRow;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct LiveProcessRow {
    pub node: String,
    pub query_id: String,
    pub user: String,
    pub current_database: String,
    pub elapsed: f64,
    pub cpu_ms: Option<f64>,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub sql_text: String,
}

/// The scan sends a bounded number of raw live statements to the owner-facing view.
impl LiveProcessRow {
    pub fn matches_owner(&self, owner: &Identity) -> bool {
        self.node == owner.node && self.current_database == owner.database
    }

    pub fn redact_for_sharing(&mut self) {
        culprit_model::hide_secrets([&mut self.current_database, &mut self.node, &mut self.query_id, &mut self.user]);
        self.sql_text =
            culprit_model::sql::redact_sql_with_grammar(&self.sql_text, culprit_clickhouse_portable::PROFILE.grammar);
    }
}

pub struct LiveProcess {
    pub id: String,
    pub user: String,
    pub database: String,
    pub sql: String,
    pub elapsed_ms: f64,
    pub cpu_ms: Option<f64>,
    pub rows_read: f64,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub memory_bytes: u64,
}

pub struct LiveProcessesRead {
    pub taken_at: String,
    pub processes: Vec<LiveProcess>,
    pub notes: Vec<ReportText>,
}

impl LiveProcesses {
    pub async fn capture(session: &impl Session, owner: &Identity, preview_bytes: u32) -> Result<LiveProcessesRead> {
        let read = &Self::READ;
        let parameters =
            vec![("row_limit", (read.row_limit + 1).to_string()), ("text_bytes", preview_bytes.to_string())];
        let rows = query_rows::<Self>(session, parameters).await?;
        // Check the lookahead row before letting it change the published coverage.
        if rows.iter().any(|row| !row.matches_owner(owner)) {
            return Err(invalid_response());
        }
        let mut notes: Vec<ReportText> = vec![message!("provider.clickhouse.live").into()];
        if rows.len() > read.row_limit as usize {
            notes.push(message!("provider.clickhouse.truncated").into());
        }
        let processes = rows
            .into_iter()
            .take(read.row_limit as usize)
            .map(|row| LiveProcess {
                id: row.query_id,
                user: row.user,
                database: row.current_database,
                sql: row.sql_text,
                elapsed_ms: row.elapsed * 1000.0,
                cpu_ms: row.cpu_ms,
                rows_read: row.read_rows as f64,
                read_bytes: row.read_bytes,
                written_bytes: row.written_bytes,
                memory_bytes: row.memory_usage,
            })
            .collect();
        Ok(LiveProcessesRead { taken_at: instant(owner.clock()?), processes, notes })
    }
}
