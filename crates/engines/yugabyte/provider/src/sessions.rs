use crate::probe::{self, node_id};
use crate::read::query;
use culprit_model::{Environment, Result, t};
use culprit_pgwire_host::{Connector, ReadSession};
use culprit_protocol::{Session, activity::LockWait};
use culprit_yugabyte_knowledge::interactive::YsqlSessions;
use std::collections::HashMap;
mod actions;
pub(crate) use actions::interrupt;

pub(crate) async fn live(connector: &Connector, environment: Environment) -> Result<YsqlSessions> {
    let mut observed = crate::read::interactive_observe(connector.clone(), culprit_model::limits::OBSERVE_TIMEOUT);
    let result = read_live(&mut observed, connector, environment).await;
    observed.finish(result).await
}
async fn read_live(
    observed: &mut ReadSession,
    connector: &Connector,
    environment: Environment,
) -> Result<YsqlSessions> {
    let p = probe::read_from(observed).await?;
    let source = if environment.is_production() {
        None
    } else {
        optional_context(
            crate::native::metadata::from_probe(observed, &connector.host, connector.port, p.clone()).await,
        )?
    };
    if p.global {
        crate::global::nodes_from(observed).await?;
    }
    let count = observed.notices();
    let session = &mut *observed;
    let layout = culprit_yugabyte_knowledge::activity::live_layout(p.global, |sql, cap| async move {
        culprit_pgwire_host::QueryRead::query(session, &sql, cap).await
    })
    .await?;
    let session = &mut *observed;
    let activity =
        culprit_yugabyte_knowledge::activity::acquire_live(p.oid, layout, p.node.as_deref(), |sql, cap| async move {
            culprit_pgwire_host::QueryRead::query(session, &sql, cap).await
        })
        .await?;
    let action_context = match source {
        Some(before) => {
            optional_context(crate::native::metadata::read(observed, &connector.host, connector.port).await)?
                .and_then(|after| before.completed_action_context(&after))
        }
        None => None,
    };
    let mut notes = vec![];
    if !p.global {
        notes.push(match p.node.as_deref() {
            Some(node) => t!("provider.yugabyte.sessions.node_scope", node = node),
            None => t!("provider.yugabyte.sessions.unknown_node_scope"),
        });
    }
    if observed.notices() != count {
        notes.push(t!("provider.yugabyte.sessions.node_skipped"));
    }
    if activity.limited {
        notes.push(t!("provider.yugabyte.sessions.truncated"));
    }
    let mut sessions = Vec::new();
    let mut transactions = HashMap::new();
    let mut backends = HashMap::new();
    for row in activity.rows {
        if row.pid == "0" {
            notes.push(t!("provider.yugabyte.sessions.no_backend"));
            continue;
        }
        let node = row.node;
        if node.is_none() {
            notes.push(t!("provider.yugabyte.sessions.unknown_node"));
        }
        let original = row.actor.and_then(|actor| actions::original(actor, node.as_deref()?));
        let id = original
            .as_ref()
            .map(|row| {
                let session = &row.key.session;
                connector.owner().spec().live_session_id(&session.id, &session.generation)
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
            backends.insert((node.clone(), row.pid), id.clone());
        }
        if let Some(tx) = row.transaction_id {
            transactions.insert(tx, id.clone());
        }
        if row.statement.is_none() && row.state.as_deref().is_none_or(|s| s == "active") {
            notes.push(t!("provider.yugabyte.sessions.hidden"));
        }
        let active = row.state.as_deref() == Some("active");
        let maintenance = active
            .then(|| {
                row.statement.as_deref().and_then(|raw| {
                    culprit_model::StatementMaintenance::classify_for_grammar(
                        raw,
                        culprit_yugabyte_portable::PROFILE.grammar(),
                    )
                    .maintenance_kind()
                })
            })
            .flatten();
        sessions.push(Session {
            resource_usage: None,
            progress_eligible: None,
            sql_context: None,
            activity_key: None,
            action_target: original
                .as_ref()
                .and_then(|original| actions::target(original, action_context.as_ref(), node.as_deref()?)),
            id,
            user: row.client.user,
            application: row.client.application,
            host: row.client.host,
            database: row.database,
            state: row.state.unwrap_or_else(|| "unknown".into()),
            command: None,
            waiting_on_lock: Some(row.waiting_on_lock),
            wait: row.wait,
            wait_resources: None,
            wait_ms: None,
            blocked_by: None,
            elapsed_ms: row.elapsed_ms,
            transaction_ms: row.transaction_ms,
            cpu_ms: None,
            reads: None,
            maintenance,
            sql: row.statement,
        });
    }
    // This session's metadata filter may include young waiters without changing application or cluster settings.
    // Native lock collection still has transaction/per-tablet caps; an empty result cannot establish absence.
    if query(observed, "SET yb_locks_min_txn_age=0").await.is_err() {
        notes.push(t!("provider.yugabyte.sessions.young_locks"));
    }
    notes.push(t!("provider.yugabyte.sessions.lock_limits"));
    let count = observed.notices();
    let (locks_sql, locks_params) = culprit_yugabyte_knowledge::activity::lock_query(p.oid, None, 2001)?;
    let locks = culprit_pgwire_host::QueryRead::query_array_rows(
        observed,
        &locks_sql,
        culprit_pgwire_host::ArrayParameter::Text(locks_params),
        2001,
    )
    .await;
    let mut waits = Vec::new();
    match locks {
        Ok(rows) => {
            if rows.len() > 2000 || observed.notices() != count {
                notes.push(t!("provider.yugabyte.sessions.locks_partial"));
            }
            for row in rows.into_iter().take(2000) {
                let waiter = node_id(&row.string("node"))
                    .and_then(|node| backends.get(&(node, row.string("pid"))).cloned())
                    .or_else(|| row.text("transaction").and_then(|id| transactions.get(&id.replace('-', "")).cloned()));
                let Some(waiter) = waiter else { continue };
                let blockers = row.string("blocked_by");
                let blocker = blockers.trim_matches(['{', '}']).split(',').find_map(|tx| {
                    let tx = tx.trim().trim_matches('"').replace('-', "");
                    (!tx.is_empty())
                        .then(|| transactions.get(&tx).cloned().unwrap_or_else(|| format!("transaction/{tx}")))
                });
                if let Some(s) = sessions.iter_mut().find(|s| s.id == waiter) {
                    s.blocked_by = s.blocked_by.take().or(blocker);
                }
                waits.push(LockWait {
                    session: waiter,
                    resource: row.text("locktype"),
                    object: row.text("object"),
                    index: None,
                    native: None,
                    mode: row.text("mode"),
                });
            }
        }
        Err(_) => notes.push(t!("provider.yugabyte.sessions.locks_unavailable")),
    }
    notes.sort();
    notes.dedup();
    let session_actions = actions::offered(&sessions, environment, connector.owner().spec());
    Ok(YsqlSessions {
        taken_at: activity.at,
        sessions,
        locks: waits,
        notes,
        session_actions,
        session_actions_note: if environment.is_production() {
            Some(t!("provider.yugabyte.sessions.actions_production"))
        } else {
            Some(t!("provider.yugabyte.sessions.actions_rules"))
        },
    })
}

pub(crate) fn target(id: &str) -> Result<(String, i32, String)> {
    culprit_yugabyte_portable::session_target(id)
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
