use crate::{client::Client, identity};
use culprit_clickhouse_knowledge::reads::{DeclaredRead, LiveProcessRow, LiveProcesses, instant};
use culprit_core::{LiveState, Result, Session, SessionStatementContext, t};

pub(crate) async fn read(client: &Client) -> Result<LiveState> {
    let client = client.session()?;
    let owner = identity::read(&client).await?;
    let read = LiveProcesses::READ;
    let rows: Vec<LiveProcessRow> = client
        .rows(read.statements[0], vec![("row_limit", (read.row_limit + 1).to_string()), ("text_bytes", "4096".into())])
        .await?;
    if rows.iter().any(|row| !row.matches_owner(&owner)) {
        return Err(crate::client::invalid_response());
    }
    let mut notes = vec![t!("provider.clickhouse.live")];
    if rows.len() > read.row_limit as usize {
        notes.push(t!("provider.clickhouse.truncated"));
    }
    let sessions = rows
        .into_iter()
        .take(read.row_limit as usize)
        .map(|r| Session {
            id: r.query_id,
            user: Some(r.user),
            database: Some(r.current_database),
            sql: Some(r.sql_text),
            sql_context: Some(SessionStatementContext::CurrentRequest),
            elapsed_ms: Some(r.elapsed * 1000.0),
            reads: Some(r.read_rows as f64),
            state: "running".into(),
            resource_usage: Some(culprit_core::SessionResourceUsage {
                memory_bytes: r.memory_usage,
                read_bytes: r.read_bytes,
                written_bytes: r.written_bytes,
            }),
            progress_eligible: Some(false),
            activity_key: None,
            action_target: None,
            application: None,
            host: None,
            command: None,
            wait: None,
            wait_ms: None,
            wait_resources: None,
            blocked_by: None,
            transaction_ms: None,
            cpu_ms: r.cpu_ms,
            waiting_on_lock: None,
        })
        .collect();
    Ok(LiveState {
        taken_at: instant(owner.clock()?),
        sessions,
        notes,
        activity_census: None,
        session_census: None,
        waits: vec![],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    })
}
