use crate::{probe, sessions::target};
use culprit_model::{ActivityKey, NativeActivityIdentity, Result, t};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire::ObservedSession;
use culprit_pgwire_host::{ArrayParameter, Connector};
use culprit_protocol::CollectionBudget;
use culprit_yugabyte_knowledge::interactive::{
    ProgressCommand, YsqlProgress, progress_activity_sql, progress_phase_sql,
};

mod index;
mod reader;
mod source;
pub use source::ProgressReader;

const MAX_PROGRESS_QUERIES: u32 = 10; // Owned setup, two three-query identity bounds, two actor points and progress.
const MAX_PROGRESS_ROWS: u32 = 1;
const PROGRESS_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const PROGRESS_TOTAL_TIMEOUT_MS: u32 = 5_000;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_queries = budget.max_queries.min(MAX_PROGRESS_QUERIES);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_PROGRESS_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_PROGRESS_ROWS);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(PROGRESS_STATEMENT_TIMEOUT_MS);
    budget.total_timeout_ms = budget.total_timeout_ms.min(PROGRESS_TOTAL_TIMEOUT_MS);
    budget
}

pub(crate) async fn read(connector: &Connector, id: &str, with_plan: bool) -> Result<(YsqlProgress, bool)> {
    target(id)?;
    let mut session = crate::read::interactive_observe(connector.clone(), culprit_model::limits::OBSERVE_TIMEOUT);
    let result = read_from(&mut session, id, with_plan, connector.owner()).await;
    session.finish(result).await
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn read_session(session: &ObservedSession, id: &str, with_plan: bool) -> Result<(YsqlProgress, bool)> {
    read_from(&mut culprit_pgwire_host::BorrowedRead::new(session), id, with_plan, crate::fixture_owner()).await
}

pub(crate) async fn read_from(
    session: &mut impl culprit_pgwire_host::NoticeRead,
    id: &str,
    with_plan: bool,
    owner: culprit_model::ResolvedEngine,
) -> Result<(YsqlProgress, bool)> {
    let (node, pid, started) = target(id)?;
    let p = probe::read_from(session).await?;
    let notices = session.notices();
    let activity = session
        .query_array_rows(
            &progress_activity_sql(p.global, p.oid, pid),
            ArrayParameter::Text(vec![started.clone(), node.clone()]),
            2,
        )
        .await?
        .into_iter()
        .next();
    let mut progress = YsqlProgress { session: id.into(), taken_at: p.now, ..Default::default() };
    progress.note = Some(t!("provider.yugabyte.progress.note"));
    let Some(row) = activity else {
        progress.note = Some(t!("provider.yugabyte.progress.backend_gone"));
        return Ok((progress, false));
    };
    progress.state = row.text("state");
    progress.running = match row.text("state").as_deref() {
        Some("active") => Some(true),
        Some("idle" | "idle in transaction" | "idle in transaction (aborted)") => Some(false),
        _ => None,
    };
    progress.statement = row.text("query").filter(|s| s != "<insufficient privilege>");
    progress.elapsed_ms = row.number("elapsed_ms").filter(|n| *n >= 0.0 && progress.running == Some(true));
    progress.wait = match (row.text("wait_event_type"), row.text("wait_event")) {
        (Some(kind), Some(event)) => Some(format!("{kind}: {event}")),
        (kind, event) => event.or(kind),
    };
    let worker = row.text("backend_type").as_deref() == Some("yb-conn-mgr worker connection");
    let partial = session.notices() != notices;
    if worker {
        progress.note = Some(t!("provider.yugabyte.progress.pooled_worker"));
    } else if partial || progress.state.is_none() {
        progress.note = Some(t!("provider.yugabyte.progress.partial"));
    }
    // Native YSQL progress views can also return retained COPY counters for an unrelated command. Select the view
    // with the shared SQL lexer (including comments), then require its own native command/status metadata.
    // Pin query_start as well as backend_start: one backend can start a different command between these reads.
    if progress.running == Some(true)
        && !worker
        && !partial
        && let (Some(query_start), Some(command)) = (
            row.text("query_start"),
            progress.statement.as_deref().and_then(|text| ProgressCommand::for_statement(text, owner)),
        )
    {
        let before = session.notices();
        let phase = if command == ProgressCommand::Index {
            // This native view is documented as local. A global Activity row does not confer a remote local epoch.
            if p.node.as_deref() != Some(node.as_str()) {
                progress.note = Some(t!("provider.yugabyte.progress.view_unavailable"));
                return Ok((progress, false));
            }
            let actor = ActivityKey {
                session: NativeActivityIdentity { id: format!("{node}/{pid}"), generation: started.clone() },
                request: Some(NativeActivityIdentity { id: "statement".into(), generation: query_start.clone() }),
                transaction: None,
            };
            let (query, params) = index::sql(p.oid, &node, &actor)?;
            session.query_array_rows(&query, ArrayParameter::Text(params), 2).await.map(|rows| rows.into_iter().next())
        } else {
            let phase_sql = progress_phase_sql(command, p.global, p.oid, pid);
            session
                .query_array_rows(&phase_sql, ArrayParameter::Text(vec![started, query_start, node]), 2)
                .await
                .map(|rows| rows.into_iter().next())
        };
        match phase {
            Ok(Some(row)) if session.notices() == before => {
                if let Some((text, note)) = command.describe(&row) {
                    progress.phase = Some(text);
                    progress.note = Some(format!("{} {note}", progress.note.as_deref().unwrap_or_default()));
                }
            }
            Ok(None) if session.notices() == before => {}
            Err(error)
                if error.detail.is_some()
                    || !matches!(
                        error.code,
                        culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                    ) =>
            {
                return Err(error);
            }
            _ => {
                progress.note = Some(t!("provider.yugabyte.progress.view_unavailable"));
            }
        }
    }
    let allowed = with_plan
        && progress.running == Some(true)
        && !worker
        && !partial
        && progress.statement.is_some()
        && (row.flag("own") || !culprit_yugabyte_knowledge::family::session::elevated(session).await?);
    Ok((progress, allowed))
}

#[cfg(feature = "native-test-support")]
pub use index::work as test_index_work;
#[cfg(feature = "native-test-support")]
pub use reader::capture as test_capture;
