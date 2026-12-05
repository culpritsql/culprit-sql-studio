use super::literal;
use crate::{native, probe, read};
use culprit_core::engine_ids;
use culprit_core::telemetry::family_activity as activity;
use culprit_core::{Result, SessionAction, SessionActionOutcome, SessionActionTarget, telemetry::*};
use culprit_pgwire_host::{Connector, QueryRead};
use culprit_yugabyte_knowledge::{activity as ysql_activity, family::activity::ActivityRow};

const ACTION_QUERIES: u32 = 9; // Setup, three identity reads at each bound, one exact backend and one signal.

pub(crate) async fn interrupt(
    connector: &Connector,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let budget = CollectionBudget {
        max_queries: ACTION_QUERIES,
        total_timeout_ms: culprit_core::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        ..Default::default()
    };
    let mut reader = culprit_pgwire_host::ReadSession::new(connector.clone(), budget.clone());
    let result = interrupt_from(&mut reader, &connector.host, connector.port, target, action, &budget).await;
    reader.finish(result).await
}

async fn interrupt_from<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
    budget: &CollectionBudget,
) -> Result<SessionActionOutcome> {
    if !target.is_valid_for(action) || target.context.target.engine() != engine_ids::YUGABYTE {
        return Err(SessionActionTarget::unavailable());
    }
    canonical_time(&target.activity.session.generation).map_err(|_| SessionActionTarget::changed())?;
    if action == SessionAction::Cancel {
        canonical_time(&target.activity.request.as_ref().ok_or_else(SessionActionTarget::changed)?.generation)
            .map_err(|_| SessionActionTarget::changed())?;
    }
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
        activity::observe_complete(&after.probe.oid.to_string(), budget.max_snapshot_rows as usize, |cap| async move {
            read_session.query(&sql, cap).await
        })
        .await?;
    let record = frame.records.first().ok_or_else(SessionActionTarget::changed)?;
    let mut original = record.facts.clone().ok_or_else(SessionActionTarget::changed)?;
    if original.client.as_ref().and_then(|client| client.application.as_deref()) == Some("culprit") {
        return Err(SessionActionTarget::unavailable());
    }
    qualify(&mut original, &node);
    context.observed_until = canonical_time(&frame.at)?;
    let current = SessionActionTarget { context, activity: original.key, statement: original.statement_identity };
    target.require_current(&current, action)?;
    let function = match action {
        SessionAction::Cancel => "pg_cancel_backend",
        SessionAction::Terminate => "pg_terminate_backend",
    };
    let request = match action {
        SessionAction::Cancel => format!(
            " AND a.state IN ('active','fastpath function call') AND a.query_start={}::timestamptz",
            literal(&target.activity.request.as_ref().ok_or_else(SessionActionTarget::changed)?.generation)
        ),
        SessionAction::Terminate => String::new(),
    };
    // The native function signals a PID, not a generation. These predicates narrow the race but are not atomic CAS.
    let row = read::query_one(
        reader,
        &format!(
            "SELECT pg_catalog.{function}(a.pid) AS signalled FROM pg_catalog.pg_stat_activity a
        WHERE a.pid={pid} AND a.datid={} AND a.backend_start={}::timestamptz
          AND a.backend_type='client backend' AND a.pid<>pg_catalog.pg_backend_pid()
          AND COALESCE(a.application_name,'')<>'culprit'
          AND pg_catalog.replace(pg_catalog.yb_get_local_tserver_uuid()::text,'-','')={}{request}",
            after.probe.oid,
            literal(&target.activity.session.generation),
            literal(&node)
        ),
    )
    .await?
    .ok_or_else(SessionActionTarget::changed)?;
    if !row.flag("signalled") {
        return Err(SessionActionTarget::signal_failed());
    }
    Ok(SessionActionOutcome::SignalSent)
}

pub(super) fn qualify(row: &mut ActivityObservation, node: &str) {
    row.key.session.id = format!("{node}/{}", row.key.session.id);
    if let Some(identity) = &mut row.statement_identity {
        identity.qualifiers.insert("node".into(), node.into());
    }
}

/// A live row uses the same canonical native fields as a selected activity observation.
pub(super) fn original(actor: ActivityRow, node: &str) -> Option<ActivityObservation> {
    let mut original = activity::bind_actor(actor).ok()?;
    qualify(&mut original, node);
    Some(original)
}

pub(super) fn target(
    original: &ActivityObservation,
    context: Option<&NativeReadContext>,
    node: &str,
) -> Option<SessionActionTarget> {
    let context = context?;
    if PostgresSessionContext::client_database_oid(original).is_none()
        || original.scope != ActivityScopeBasis::SessionDatabase
    {
        return None;
    }
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { return None };
    if member.native.id != node {
        return None;
    }
    let target = SessionActionTarget {
        context: context.clone(),
        activity: original.key.clone(),
        statement: original.statement_identity.clone(),
    };
    target.is_valid_for(SessionAction::Terminate).then_some(target)
}

pub(super) fn offered(
    sessions: &[culprit_core::Session],
    environment: culprit_core::Environment,
    profile: &culprit_core::Profile,
) -> Vec<SessionAction> {
    if environment.is_production() {
        return vec![];
    }
    profile
        .session_actions()
        .into_iter()
        .filter(|action| {
            sessions
                .iter()
                .any(|session| session.action_target.as_ref().is_some_and(|target| target.is_valid_for(*action)))
        })
        .collect()
}

#[cfg(test)]
mod tests;
