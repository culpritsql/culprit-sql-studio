//! An authenticated frame contributes all observed wait edges. Only an unambiguous,
//! locally qualified session generation may contribute the request and lock detail.

use std::collections::{BTreeMap, BTreeSet, HashMap, btree_map::Entry};

use super::{Blocking, BlockingClassifier, Graph};
use crate::activity::{ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, ActivityWaitOwner};
use crate::{NativeReadContext, Session, SessionStatementContext};
use culprit_model::{
    error::Result,
    error_detail::CollectionStop,
    plan::{DefinitionPayload, digest},
};

/// Classify one already validated frame. The binding selects the classifier for its owner.
pub fn from_activity<S: ActivitySession, L: ActivityLock + Clone>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    context: &NativeReadContext,
    classifier: &impl BlockingClassifier,
) -> Result<Option<Blocking<L>>> {
    let edges: Vec<_> = index
        .blocking_observations()
        .into_iter()
        .map(|edge| {
            let session = edge.waiter.session;
            let waiter = ActivityWaitOwner::Session { id: session.id, generation: Some(session.generation) };
            (edge.owner, waiter)
        })
        .collect();
    let keys = owner_keys(&edges)?;
    let mut children = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (owner, waiter) in &edges {
        if owner != waiter {
            children.entry(keys[owner].as_str()).or_default().insert(keys[waiter].as_str());
        }
    }

    let mut sessions = HashMap::new();
    let mut lock_of = HashMap::new();
    if context.has_qualified_local_owner() {
        for (owner, key) in &keys {
            let Some(identity) = owner.session() else { continue };
            let Some(&[row]) = index.by_session().get(&identity).map(Vec::as_slice) else { continue };
            if !index.has_session_generation_authority(&row.key.session) {
                continue;
            }
            sessions.insert(key.as_str(), session(row));
            if let Some([resource]) = row.wait.as_ref().and_then(|wait| wait.resources.as_deref()) {
                lock_of.insert(key.as_str(), resource);
            }
        }
    }
    let contexts = sessions.iter().map(|(key, session)| (*key, session)).collect();
    let owners = keys.iter().map(|(owner, key)| (key.as_str(), *owner)).collect();
    Ok(Graph { children, contexts, lock_of, owners }.render(classifier))
}

// The digest is both a stable graph key and the tie-breaker for equally sized chains.
// A native display id alone cannot distinguish owners or session generations.
fn owner_keys(edges: &[(ActivityWaitOwner, ActivityWaitOwner)]) -> Result<BTreeMap<&ActivityWaitOwner, String>> {
    let mut keys = BTreeMap::new();
    for owner in edges.iter().flat_map(|(owner, waiter)| [owner, waiter]) {
        if let Entry::Vacant(slot) = keys.entry(owner) {
            let bytes =
                serde_json::to_vec(&("blocking-owner-v1", owner)).map_err(|_| CollectionStop::InvalidPage.error())?;
            slot.insert(digest(&bytes));
        }
    }
    Ok(keys)
}

fn number(value: &Option<String>) -> Option<f64> {
    value.as_deref()?.parse().ok()
}
fn session<S: ActivitySession, L: ActivityLock>(row: &ActivityPoint<S, L>) -> Session {
    Session {
        resource_usage: None,
        progress_eligible: None,
        sql_context: (row.key.request.is_some() && matches!(&row.statement, DefinitionPayload::Available { .. }))
            .then_some(SessionStatementContext::CurrentRequest),
        activity_key: Some(row.key.clone()),
        id: row.key.session.id.clone(),
        action_target: None,
        user: row.client.as_ref().and_then(|client| client.user.clone()),
        application: row.client.as_ref().and_then(|client| client.application.clone()),
        host: row.client.as_ref().and_then(|client| client.host.clone()),
        database: row.database.clone(),
        state: row.state.clone(),
        command: row.command.clone(),
        wait: row.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        wait_ms: row.wait.as_ref().and_then(|wait| number(&wait.elapsed_ms)),
        wait_resources: None,
        blocked_by: None,
        elapsed_ms: number(&row.elapsed_ms),
        transaction_ms: number(&row.transaction_age_ms),
        cpu_ms: None,
        reads: None,
        sql: match &row.statement {
            DefinitionPayload::Available { text, .. } => Some(text.clone()),
            _ => None,
        },
        maintenance: (row.is_valid()
            && !row.idle
            && row.key.request.is_some()
            && row.statement_identity.is_some()
            && row.statement.is_available())
        .then(|| row.statement_maintenance.and_then(culprit_model::StatementMaintenance::maintenance_kind))
        .flatten(),
        waiting_on_lock: row.waiting_on_lock,
    }
}
