//! Unexpected backend terminations are an evictable record set, not an error rate or a complete SQL error log.
use crate::{global, probe::Probe};
use culprit_core::{
    CounterScope, Coverage, Error, QueryTermination, Result, SnapshotOptions, TerminationHistory, TerminationReason,
};
use culprit_pgwire::NoticeRead;
#[cfg(test)]
use culprit_pgwire::{BorrowedRead, ObservedSession};
use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, Population, TerminationReason as NativeReason, Visibility, terminations_sql},
};
use std::collections::BTreeSet;

const MAX_RECORDS: usize = 1000;

pub(crate) async fn collect(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    coverage: &mut Coverage,
) -> Option<TerminationHistory> {
    let result = crate::read::substep_deadline(
        culprit_core::limits::OBSERVE_TIMEOUT,
        read_from(session, probe, options, MAX_RECORDS),
    )
    .await;
    let history = coverage.read(&DocdbRead::Terminations.source(), result)?;
    coverage.completed(&DocdbRead::Terminations.source(), history.events.len());
    if history.partial {
        coverage.partial(
            &DocdbRead::Terminations.source(),
            culprit_core::message!("provider.yugabyte.coverage.terminations_partial"),
        );
    }
    Some(history)
}

#[cfg(test)]
pub(crate) async fn read(
    session: &ObservedSession,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<TerminationHistory> {
    read_from(&mut BorrowedRead::new(session), probe, options, limit).await
}
pub(crate) async fn read_from(
    session: &mut impl NoticeRead,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<TerminationHistory> {
    let end = culprit_core::format::epoch_seconds(&probe.now)
        .ok_or_else(|| Error::invalid(culprit_core::message!("provider.yugabyte.error.invalid_termination_time")))?;
    let minutes = options.window_in_minutes().min(culprit_core::MAX_WINDOW_MINUTES);
    let start = end - f64::from(minutes) * 60.0;
    let before = session.notices();
    // Global views cannot filter an owner id for these records. Preserve native local visibility for restricted
    // logins instead of relying on a remote view's privilege mapping to establish a role boundary.
    let cluster = probe.global && probe.statement_role.is_none();
    let inventory = if cluster { Some(Ok::<_, culprit_core::Error>(global::nodes_from(session).await?)) } else { None };
    let relation = if cluster { "pg_catalog.\"gv$yb_terminated_queries\"" } else { "pg_catalog.yb_terminated_queries" };
    let node = if cluster {
        "server_uuid::text".into()
    } else {
        format!("'{}'::text", probe.node.as_deref().unwrap_or("unknown"))
    };
    let privilege = match probe.statement_role {
        Some(role) => format!(
            "NOT {} AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND oid={role})",
            crate::probe::ALL_STATS,
        ),
        None => crate::probe::ALL_STATS.to_owned(),
    };
    let limit = limit.clamp(1, MAX_RECORDS);
    let local_node = probe.node.as_deref().and_then(|node| NodeId::parse(node).ok());
    let population = if cluster { Some(Population::Cluster) } else { local_node.as_ref().map(Population::Local) };
    let bounds = crate::ash::observe_window(&probe.now, start).ok();
    // Never fetch query text, backend PIDs or arbitrary native messages.
    let sql = if let Some((population, bounds)) = population.zip(bounds) {
        let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
        terminations_sql(population, visibility, &bounds, limit as u32)?
    } else {
        // Keep the existing bounded query for long windows and for an unidentified local member.
        format!(
            "SELECT query_id::text AS query,{node} AS node,{} AS started,{} AS ended,
            CASE WHEN termination_reason='Terminated by SIGKILL' THEN 'sigkill'
            WHEN termination_reason='Terminated by SIGSEGV' THEN 'sigsegv'
            WHEN termination_reason LIKE 'temporary file size exceeds temp_file_limit%' THEN 'temp-file-limit'
            ELSE 'other' END AS reason FROM {relation}
            WHERE databasename='{}' AND query_end_time>=to_timestamp({start}) AND query_end_time<to_timestamp({end})
            AND {privilege} ORDER BY query_end_time DESC,query_start_time DESC,query_id LIMIT {}",
            crate::probe::timestamp("query_start_time"),
            crate::probe::timestamp("query_end_time"),
            probe.database.replace('\'', "''"),
            limit + 1
        )
    };
    let rows = session.query(&sql, limit + 1).await?;
    let truncated = rows.len() > limit;
    let rows = rows.into_iter().take(limit);
    let mut partial = truncated;
    let mut seen = BTreeSet::new();
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(YugabyteRow::Terminations(event)) = DocdbRead::Terminations.decode(|name| row.value(name)) else {
            partial = true;
            continue;
        };
        let ended_at: String = event.ended.into();
        let Some(ended) = culprit_core::format::epoch_seconds(&ended_at).filter(|at| *at >= start && *at < end) else {
            partial = true;
            continue;
        };
        let started_at = event
            .started
            .filter(|at| culprit_core::format::epoch_seconds(at.as_str()).is_some_and(|time| time <= ended))
            .map(Into::into);
        partial |= started_at.is_none();
        let node: String = event.node.into();
        seen.insert(node.clone());
        let node = Some(node);
        let query_id = event.query.filter(|id| !(0..=12).contains(id)).map(|id| id.to_string());
        let reason = match event.reason {
            NativeReason::Sigkill => TerminationReason::Sigkill,
            NativeReason::Sigsegv => TerminationReason::Sigsegv,
            NativeReason::TempFileLimit => TerminationReason::TempFileLimit,
            NativeReason::Other => TerminationReason::Other,
        };
        events.push(QueryTermination { query_id, node, started_at, ended_at, reason });
    }
    let nodes = if let Some(inventory) = inventory {
        match inventory.ok().zip(global::nodes_from(session).await.ok()) {
            Some((a, b)) if a == b && seen.is_subset(&a) => a,
            _ => {
                partial = true;
                seen
            }
        }
    } else {
        partial |= probe.node.is_none();
        probe.node.iter().cloned().collect()
    };
    let window = session
        .query(
            &format!(
                "SELECT {} AS start,{} AS end,{} AS allowed",
                crate::probe::timestamp(&format!("to_timestamp({start})")),
                crate::probe::timestamp(&format!("to_timestamp({end})")),
                privilege
            ),
            2,
        )
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::invalid(culprit_core::message!("provider.yugabyte.error.no_termination_bounds")))?;
    if !window.flag("allowed") {
        return Err(Error::new(
            culprit_core::ErrorCode::PermissionDenied,
            culprit_core::message!("provider.yugabyte.error.privilege_changed_terminations"),
        ));
    }
    partial |= session.notices() != before;
    let mut notes = vec![
        culprit_core::message!("provider.yugabyte.terminations.scope"),
        culprit_core::message!("provider.yugabyte.terminations.dates"),
        culprit_core::message!("provider.yugabyte.terminations.sigkill"),
    ];
    if probe.global && !cluster {
        notes.push(culprit_core::message!("provider.yugabyte.terminations.local"));
    }
    let source_message = culprit_core::message!(
        "model.observation.source.ysql",
        relation = "yb_terminated_queries",
        scope = if cluster {
            "cluster"
        } else if probe.node.is_some() {
            "node"
        } else {
            "unknown"
        },
        node = probe.node.as_deref().unwrap_or_default(),
        limited = "no",
        role = ""
    );
    let visibility_message = match probe.statement_role {
        None => culprit_core::message!("provider.yugabyte.terminations.complete_visibility"),
        Some(role) => culprit_core::message!("provider.yugabyte.terminations.role_visibility", role = role.to_string()),
    };
    Ok(TerminationHistory {
        source: culprit_core::LocalizedText::new(source_message),
        requested_start: window.string("start"),
        requested_end: window.string("end"),
        scope: if cluster { CounterScope::Cluster } else { CounterScope::Node },
        nodes: nodes.into_iter().collect(),
        visibility: culprit_core::LocalizedText::new(visibility_message),
        partial,
        notes: notes.into_iter().map(culprit_core::LocalizedText::new).collect(),
        events,
    })
}
