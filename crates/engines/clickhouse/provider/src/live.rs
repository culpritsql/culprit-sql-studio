use crate::{client::Client, identity};
use culprit_clickhouse_knowledge::reads::LiveProcesses;
use culprit_core::{LiveState, Session, SessionResourceUsage, SessionStatementContext};
use culprit_model::Result;

pub(crate) async fn read(client: &Client) -> Result<LiveState> {
    let client = client.session()?;
    let owner = identity::read(&client).await?;
    let read = LiveProcesses::capture(&client, &owner).await?;
    let sessions = read
        .processes
        .into_iter()
        .map(|r| Session {
            id: r.id,
            user: Some(r.user),
            database: Some(r.database),
            sql: Some(r.sql),
            sql_context: Some(SessionStatementContext::CurrentRequest),
            elapsed_ms: Some(r.elapsed_ms),
            reads: Some(r.rows_read),
            state: "running".into(),
            resource_usage: Some(SessionResourceUsage {
                memory_bytes: r.memory_bytes,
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
        taken_at: read.taken_at,
        sessions,
        notes: read.notes,
        activity_census: None,
        session_census: None,
        waits: vec![],
        session_actions: vec![],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    })
}
