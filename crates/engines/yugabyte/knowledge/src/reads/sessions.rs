//! Live YSQL backends, qualified session actions, and bounded DocDB lock evidence.
use super::{
    global, native,
    probe::{self, node_id},
};
use crate::{
    activity::LiveRow,
    family::session::{own_name, parts::Parts, refused_only_this_statement, unseen_sessions},
    interactive::YsqlSessions,
    own_node::{self, OwnNode},
};
use culprit_model::{
    Engine, Environment, ErrorCode, Result,
    i18n::{MessageValue, ReportText},
    message,
    profile::UNKNOWN_SESSION_STATE,
    t,
};
use culprit_protocol::{
    ActivityWaitOwner, NativeReadContext, Session, SessionStatementContext, TransactionWaitOwner,
    activity::{AnswerPart, LockWait, MissingPart, MissingReason},
    text_query::{ArrayParameter, NoticeRead, Row, query},
};
use std::{
    collections::{BTreeSet, HashMap},
    convert::Infallible,
};
pub mod actions;
#[cfg(test)]
mod tests;

const MAX_LOCK_ROWS: usize = 2000;

pub async fn read_live(
    observed: &mut impl NoticeRead,
    host: &str,
    port: u16,
    owner: Engine,
    environment: Environment,
) -> Result<YsqlSessions> {
    let p = named_probe(observed).await?;
    let source = if environment.is_production() {
        None
    } else {
        optional_context(native::metadata::from_probe(observed, host, port, p.clone()).await)?
    };
    if p.global {
        global::nodes_from(observed).await?;
    }
    let count = observed.notices();
    let session = &mut *observed;
    let layout =
        crate::activity::live_layout(p.global, |sql, cap| async move { session.query(&sql, cap).await }).await?;
    let session = &mut *observed;
    let activity = crate::activity::acquire_live(p.oid, layout, p.node.as_deref(), |sql, cap| async move {
        session.query(&sql, cap).await
    })
    .await?;
    let action_context = match source {
        Some(before) => optional_context(native::metadata::read(observed, host, port).await)?
            .and_then(|after| before.completed_action_context(&after)),
        None => None,
    };

    let partial = observed.notices() != count;
    let (mut live, mut notes) =
        SessionIndex::from_activity(&p, owner, activity.rows, activity.native_rows, partial, action_context.as_ref());
    let unseen_sessions = match live.hidden.len() as u64 {
        0 => None,
        hidden => Some(unseen_sessions(&own_name(observed, owner.spec()).await?, hidden)),
    };
    // The sessions are there. The locks only add a part.
    let mut parts = Parts::default();
    let locks = live.read_locks(observed, p.oid, &mut notes);
    let locks = parts.ask(AnswerPart::Locks, locks).await?.unwrap_or_default();
    let sessions = live.sessions;
    let missing = parts.into_missing();
    let denied =
        MissingPart { part: AnswerPart::Locks, reason: MissingReason::Refused { code: ErrorCode::PermissionDenied } };
    if missing.contains(&denied) {
        let login = own_name(observed, owner.spec()).await?;
        notes.push(message!("provider.yugabyte.sessions.locks_denied", login = login).into());
    }
    notes.sort_by(|one, other| one.as_str().cmp(other.as_str()));
    notes.dedup_by(|one, other| one.as_str() == other.as_str());
    let session_actions = crate::family::session::actions::offered(&sessions, environment, owner.spec());
    Ok(YsqlSessions {
        taken_at: activity.at,
        sessions,
        locks,
        missing,
        unseen_sessions,
        unresolved_owners: live.unresolved_owners.into_iter().collect(),
        notes,
        session_actions,
        session_actions_note: if environment.is_production() {
            Some(t!("provider.yugabyte.sessions.actions_production"))
        } else {
            Some(t!("provider.yugabyte.sessions.actions_rules"))
        },
    })
}

/// Nobody can end a session without the name of its node. Before 2026.1 a node behind the connection manager shows it only in
/// the samples of sessions that worked there, so a quiet one needs a session that works: this one. Its sample stays for the
/// reads that follow.
async fn named_probe(reader: &mut impl NoticeRead) -> Result<probe::Probe> {
    let probe = probe::read_from(reader).await?;
    if probe.node.is_some() || probe.own_node() != OwnNode::LookedUp {
        return Ok(probe);
    }
    match reader.query(own_node::BE_SAMPLED, 1).await {
        Ok(_) => probe::read_from(reader).await,
        // The sessions are worth showing without the name too.
        Err(error) if refused_only_this_statement(&error) => Ok(probe),
        Err(error) => Err(error),
    }
}

fn optional_context<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(context) => Ok(Some(context)),
        Err(error)
            if (error.detail.is_none()
                && matches!(
                    error.code,
                    culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                ))
                || matches!(
                    error.detail,
                    Some(culprit_model::ErrorDetail::CollectionStopped(
                        culprit_protocol::CollectionStop::SourceUnavailable
                            | culprit_protocol::CollectionStop::InvalidPage
                    ))
                ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[derive(Default)]
struct SessionIndex {
    sessions: Vec<Session>,
    /// The server says whose these are, but not what they do. One of them is only shown if it takes part in a wait.
    hidden: Vec<Session>,
    transactions: HashMap<String, String>,
    backends: HashMap<(String, String), String>,
    unresolved_owners: BTreeSet<ActivityWaitOwner>,
}

impl SessionIndex {
    fn from_activity(
        p: &probe::Probe,
        owner: Engine,
        rows: Vec<LiveRow>,
        native_rows: u32,
        partial: bool,
        context: Option<&NativeReadContext>,
    ) -> (Self, Vec<ReportText>) {
        let mut notes = vec![];
        if !p.global {
            notes.push(match p.node.as_deref() {
                Some(node) => message!("provider.yugabyte.sessions.node_scope", node = node).into(),
                None => message!("provider.yugabyte.sessions.unknown_node_scope").into(),
            });
            notes.extend(p.no_global_views().map(ReportText::from));
        }
        if partial {
            notes.push(message!("provider.yugabyte.sessions.node_skipped").into());
        }
        notes.extend(crate::family::activity::left_out(rows.len(), native_rows));

        let mut index = Self::default();
        for row in rows {
            if row.pid.is_empty() || row.pid == "0" {
                notes.push(message!("provider.yugabyte.sessions.no_backend").into());
                continue;
            }
            index.include(owner, row, context, &mut notes);
        }
        (index, notes)
    }

    fn include(
        &mut self,
        owner: Engine,
        row: LiveRow,
        context: Option<&NativeReadContext>,
        notes: &mut Vec<ReportText>,
    ) {
        let node = row.node;
        let is_hidden = row.started.is_none() && row.state.is_none();
        if node.is_none() && !is_hidden {
            notes.push(message!("provider.yugabyte.sessions.unknown_node").into());
        }
        let original = row.actor.and_then(|actor| actions::original(actor, node.as_deref()?));
        let id = original
            .as_ref()
            .map(|row| {
                let session = &row.key.session;
                owner.spec().live_session_id(&session.id, &session.generation)
            })
            .unwrap_or_else(|| {
                format!(
                    "{}/{}/{}",
                    node.as_deref().unwrap_or("unknown"),
                    row.pid,
                    row.started.as_deref().unwrap_or_default()
                )
            });
        if let Some(node) = &node {
            self.backends.insert((node.clone(), row.pid), id.clone());
        }
        if let Some(tx) = row.transaction_id {
            self.transactions.insert(tx, id.clone());
        }
        let active = row.state.as_deref() == Some("active");
        let maintenance = active
            .then(|| {
                row.statement.as_deref().ok().and_then(|raw| {
                    culprit_model::StatementMaintenance::classify_for_grammar(raw, owner.grammar()).maintenance_kind()
                })
            })
            .flatten();
        let (sql, sql_unavailable) = Session::sql_or_reason(row.statement, None);
        let sessions = if is_hidden { &mut self.hidden } else { &mut self.sessions };
        sessions.push(Session {
            resource_usage: None,
            progress_eligible: None,
            blocking_status: None,
            sql_context: sql.as_ref().map(|_| SessionStatementContext::of_statement(active)),
            code: None,
            activity_key: None,
            action_target: original.as_ref().and_then(|original| actions::target(original, context, node.as_deref()?)),
            id,
            user: row.client.user,
            application: row.client.application,
            host: row.client.host,
            database: row.database,
            state: row.state.unwrap_or_else(|| UNKNOWN_SESSION_STATE.into()),
            command: None,
            waiting_on_lock: (!is_hidden).then_some(row.waiting_on_lock),
            wait: row.wait,
            wait_resources: None,
            wait_ms: None,
            blocked_by: None,
            elapsed_ms: row.elapsed_ms,
            transaction_ms: row.transaction_ms,
            cpu_ms: None,
            reads: None,
            maintenance,
            sql,
            sql_unavailable,
        });
    }

    async fn read_locks(
        &mut self,
        observed: &mut impl NoticeRead,
        database: u32,
        notes: &mut Vec<ReportText>,
    ) -> Result<Vec<LockWait<Infallible>>> {
        // This session's metadata filter may include young waiters without changing application or cluster settings.
        // Native lock collection still has transaction/per-tablet caps; an empty result cannot establish absence.
        if let Err(error) = query(observed, "SET yb_locks_min_txn_age=0").await {
            if !refused_only_this_statement(&error) {
                return Err(error);
            }
            notes.push(message!("provider.yugabyte.sessions.young_locks").into());
        }
        notes.push(message!("provider.yugabyte.sessions.lock_limits").into());
        let count = observed.notices();
        let (locks_sql, locks_params) = crate::activity::lock_query(database, None, MAX_LOCK_ROWS)?;
        let rows = observed.query_array_rows(&locks_sql, ArrayParameter::Text(locks_params), MAX_LOCK_ROWS).await?;
        if observed.notices() != count {
            notes.push(message!("provider.yugabyte.sessions.locks_partial").into());
        }
        let all = rows.first().and_then(|row| row.string("all_rows").parse::<usize>().ok()).unwrap_or(rows.len());
        if all > rows.len() {
            // A rounded count could say that all of them are here.
            let count = |waits: usize| MessageValue::Digits(waits.to_string());
            let left_out =
                message!("provider.yugabyte.sessions.waits_left_out", shown = count(rows.len()), all = count(all));
            notes.push(left_out.into());
        }
        let (mut waits, mut without_a_session) = (Vec::new(), BTreeSet::new());
        for row in &rows {
            match self.lock(row) {
                Some(wait) => waits.push(wait),
                None => _ = without_a_session.insert(row.text("transaction")),
            }
        }
        if !without_a_session.is_empty() {
            let count = without_a_session.len();
            notes.push(message!("provider.yugabyte.sessions.waits_without_a_session", count = count).into());
        }
        Ok(waits)
    }

    fn show(&mut self, session: &str) {
        if let Some(at) = self.hidden.iter().position(|hidden| hidden.id == session) {
            self.sessions.push(self.hidden.remove(at));
        }
    }

    fn lock(&mut self, row: &Row) -> Option<LockWait<Infallible>> {
        let waiter = node_id(&row.string("node"))
            .and_then(|node| self.backends.get(&(node, row.string("pid"))).cloned())
            .or_else(|| row.text("transaction").and_then(|id| self.transactions.get(&id.replace('-', "")).cloned()));
        let waiter = waiter?;
        let blockers = row.string("blocked_by");
        let blocker = blockers
            .trim_matches(['{', '}'])
            .split(',')
            .map(|tx| tx.trim().trim_matches('"').replace('-', ""))
            .find(|tx| !tx.is_empty())
            .map(|tx| match self.transactions.get(&tx) {
                Some(session) => session.clone(),
                // Its session is on a node this read didn't reach, or its row went before the locks were read.
                None => {
                    let owner = TransactionWaitOwner::Active;
                    self.unresolved_owners.insert(ActivityWaitOwner::Transaction { native_id: tx.clone(), owner });
                    tx
                }
            });
        for session in std::iter::once(&waiter).chain(&blocker) {
            self.show(session);
        }
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == waiter) {
            s.waiting_on_lock = Some(true);
            s.wait_ms = s.wait_ms.or(row.number("wait_ms"));
            s.blocked_by = s.blocked_by.take().or(blocker);
        }
        Some(LockWait {
            session: waiter,
            resource: row.text("locktype"),
            object: row.text("object"),
            index: None,
            native: None,
            mode: row.text("mode"),
        })
    }
}
