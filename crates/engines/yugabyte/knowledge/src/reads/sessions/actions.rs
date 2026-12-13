use crate::family::session::actions;
use crate::reads::{native, probe};
use crate::{
    activity::{self as ysql_activity, local},
    family::{activity::ActivityRow, activity_point::BackendPoint},
};
use culprit_model::{Result, SessionAction, time::canonical_time};
use culprit_protocol::text_query::{ArrayParameter, QueryRead};
use culprit_protocol::{
    CollectionBudget, NativeReadContext, SessionActionOutcome, SessionActionTarget, SourcePartition,
};

pub const ACTION_QUERIES: u32 = 9; // Setup, three identity reads at each bound, one exact backend and one signal.

pub async fn interrupt_from<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
    budget: &CollectionBudget,
) -> Result<SessionActionOutcome> {
    actions::validate(target, action, culprit_yugabyte_portable::ID)?;
    let (node, pid) = target.activity.session.id.split_once('/').ok_or_else(SessionActionTarget::changed)?;
    let node = probe::node_id(node)
        .filter(|node| node.bytes().any(|byte| byte != b'0'))
        .ok_or_else(SessionActionTarget::changed)?;
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
        .ok_or_else(SessionActionTarget::changed)?;
    let before = native::metadata::read(reader, host, port).await?;
    let after = native::metadata::read(reader, host, port).await?;
    if !before.same_activity_source(&after) {
        return Err(SessionActionTarget::changed());
    }
    let mut context = before.completed_action_context(&after).ok_or_else(SessionActionTarget::unavailable)?;
    if node != after.node {
        return Err(SessionActionTarget::changed());
    }
    let sql = ysql_activity::target_query(pid);
    let read_session = &mut *reader;
    let frame =
        local::acquire(&after.probe.oid.to_string(), &node, budget.max_snapshot_rows as usize, |cap| async move {
            read_session.query(&sql, cap).await
        })
        .await?
        .require_complete()?;
    let [Some(original)] = frame.rows.as_slice() else {
        return Err(SessionActionTarget::changed());
    };
    if original.client.as_ref().and_then(|client| client.application.as_deref()) == Some("culprit") {
        return Err(SessionActionTarget::unavailable());
    }
    context.observed_until = canonical_time(&frame.at)?;
    let current =
        SessionActionTarget { context, activity: original.key.clone(), statement: original.statement_identity.clone() };
    target.require_current(&current, action)?;
    let mut params = vec![target.activity.session.generation.clone(), node];
    if action == SessionAction::Cancel {
        params.push(target.activity.request.as_ref().ok_or_else(SessionActionTarget::changed)?.generation.clone());
    }
    let sql = ysql_activity::signal_backend_sql(action, after.probe.oid, pid);
    let rows = reader.query_array_rows(&sql, ArrayParameter::Text(params), 2).await?;
    let [row] = rows.as_slice() else {
        return Err(SessionActionTarget::changed());
    };
    if row.value("signalled") != Some(Some("t")) {
        return Err(SessionActionTarget::signal_failed());
    }
    Ok(SessionActionOutcome::SignalSent)
}

pub(super) fn original(actor: ActivityRow, node: &str) -> Option<BackendPoint> {
    local::qualify(actor, node).ok()
}

pub(super) fn target(
    original: &BackendPoint,
    context: Option<&NativeReadContext>,
    node: &str,
) -> Option<SessionActionTarget> {
    let context = context?;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { return None };
    if member.native.id != node {
        return None;
    }
    actions::target(context, original)
}

#[cfg(test)]
mod tests;
