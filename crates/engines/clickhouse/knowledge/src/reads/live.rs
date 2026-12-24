use culprit_model::{Result, i18n::ReportText, message};

use super::{DeclaredRead, Identity, LiveProcesses, Session, instant, invalid_response, query_rows};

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
        let rows = query_rows::<Self>(
            session,
            read.statements[0],
            vec![("row_limit", (read.row_limit + 1).to_string()), ("text_bytes", preview_bytes.to_string())],
        )
        .await?;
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
