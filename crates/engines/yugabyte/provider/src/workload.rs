use crate::read::{NoticeRead, Row, query, query_bounded};
use crate::{
    probe::{Probe, node_id},
    sources,
};
use culprit_model::{
    Coverage, ErrorDetail, Result, WorkloadKind, t,
    workload::{CounterScope, CounterSet, Spread},
};
use culprit_yugabyte_knowledge::row::Columns;
use culprit_yugabyte_knowledge::scan::{YugabyteStatement as QueryStat, YugabyteWorkload as Workload};
use culprit_yugabyte_knowledge::statement_metrics::Instruments;
use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{StatementEpochSource, statement_epochs_sql},
    retries::RetryCounts,
};
use std::collections::BTreeMap;
#[cfg(test)]
mod tests;

async fn epochs(session: &mut impl NoticeRead, probe: &Probe, coverage: &mut Coverage) -> Result<(CounterSet, bool)> {
    let mut result = CounterSet {
        scope: if probe.cluster { CounterScope::Cluster } else { CounterScope::Node },
        members: BTreeMap::new(),
        complete: false,
    };
    let relation = if probe.cluster {
        let found = match crate::global::configured_name(session, "pg_stat_statements_info").await {
            Err(error) if terminal(&error) => return Err(error),
            result => result.ok().flatten(),
        };
        match found {
            Some(relation) => Some(relation),
            None => {
                coverage.partial(
                    &DocdbRead::CounterEpochs.source(),
                    culprit_model::message!("provider.yugabyte.coverage.epochs_not_configured"),
                );
                return Ok((result, false));
            }
        }
    } else {
        None
    };
    let before = session.notices();
    let source = if let Some((schema, relation)) = relation.as_ref() {
        StatementEpochSource::Global { schema, relation }
    } else {
        StatementEpochSource::Local {
            info_schema: probe.statement_info.then(|| probe.statement_schema.as_deref().unwrap_or("pg_catalog")),
        }
    };
    let sql = statement_epochs_sql(source);
    let mut local_owner = false;
    let response = match query(session, &sql).await {
        Err(error) if terminal(&error) => return Err(error),
        response => response,
    };
    if let Some(rows) = coverage.read_rows(&DocdbRead::CounterEpochs.source(), response) {
        result.complete = session.notices() == before;
        local_owner = !probe.cluster
            && rows.len() == 1
            && probe.node.as_deref().and_then(culprit_yugabyte_knowledge::statements::node_member).is_some()
            && rows[0].text("node") == probe.node
            && rows[0]
                .text("started")
                .as_deref()
                .and_then(|at| culprit_model::time::canonical_time(at).ok())
                .zip(probe.started.as_deref().and_then(|at| culprit_model::time::canonical_time(at).ok()))
                .is_some_and(|(current, original)| current == original);
        for row in rows {
            match DocdbRead::CounterEpochs.decode(|name| row.value(name)) {
                Ok(YugabyteRow::CounterEpochs(epoch))
                    if probe.cluster || probe.node.as_deref() == Some(epoch.node.as_str()) =>
                {
                    if result.members.insert(epoch.node.into(), epoch.reset).is_some() {
                        result.complete = false;
                    }
                }
                _ => result.complete = false,
            }
        }
        if probe.cluster {
            match query(session, "SELECT uuid::text AS node FROM yb_servers()").await {
                Ok(rows) => {
                    let expected: Option<std::collections::BTreeSet<_>> =
                        rows.iter().map(|r| node_id(&r.string("node"))).collect();
                    if expected
                        .as_ref()
                        .is_none_or(|ids| ids.is_empty() || ids != &result.members.keys().cloned().collect())
                    {
                        result.complete = false;
                    }
                }
                Err(error) if terminal(&error) => return Err(error),
                Err(_) => result.complete = false,
            }
        }
    }
    if !result.epochs_known() {
        coverage.partial(
            &DocdbRead::CounterEpochs.source(),
            culprit_model::message!("provider.yugabyte.coverage.epochs_incomplete"),
        );
    }
    Ok((result, local_owner))
}

fn terminal(error: &culprit_model::Error) -> bool {
    matches!(error.detail, Some(ErrorDetail::CollectionStopped(_)))
}

async fn observed_epochs(
    session: &mut impl NoticeRead,
    probe: &Probe,
    coverage: &mut Coverage,
) -> Option<(CounterSet, bool)> {
    match epochs(session, probe, coverage).await {
        Ok(point) => Some(point),
        Err(error) => {
            let _ = coverage.read::<()>(&DocdbRead::CounterEpochs.source(), Err(error));
            None
        }
    }
}
async fn statement_rows(
    session: &mut impl NoticeRead,
    probe: &Probe,
    relation: &str,
    top: u32,
) -> culprit_model::Result<(Vec<Row>, bool)> {
    let columns = crate::native::statements::columns(session, relation).await?;
    culprit_yugabyte_knowledge::statements::acquire_ranked(
        relation,
        &columns,
        probe.oid,
        probe.statement_role,
        probe.cluster,
        top,
        |sql, limit| async move { query_bounded(session, &sql, limit).await },
    )
    .await
}

pub(crate) async fn read(
    session: &mut impl NoticeRead,
    probe: &Probe,
    top: u32,
    coverage: &mut Coverage,
    profile: &culprit_model::Profile,
) -> Option<Workload> {
    if !probe.statements {
        coverage.recorded_message(
            &sources::WORKLOAD,
            culprit_model::SourceState::Unavailable,
            culprit_model::message!("provider.yugabyte.coverage.statements_unavailable"),
        );
        coverage.lacking(
            culprit_model::Capability::PgStatStatements,
            culprit_model::message!("provider.yugabyte.capability.statements.unavailable"),
            Some(t!("provider.yugabyte.capability.statements.enable")),
        );
        return None;
    }
    if probe.cluster {
        coverage.read(&sources::WORKLOAD, crate::global::nodes_from(session).await)?;
    }
    let (mut counter_set, before_owner) = observed_epochs(session, probe, coverage).await?;
    let relation = if probe.cluster {
        "pg_catalog.\"gv$pg_stat_statements\"".into()
    } else {
        profile.dialect().qualified(&[probe.statement_schema.as_deref().unwrap_or("pg_catalog"), "pg_stat_statements"])
    };
    let before = session.notices();
    let result = statement_rows(session, probe, &relation, top).await;
    let truncated = result.as_ref().is_ok_and(|(_, truncated)| *truncated);
    let rows = coverage.read_rows(&sources::WORKLOAD, result.map(|(rows, _)| rows))?;
    if truncated {
        coverage.partial(&sources::WORKLOAD, culprit_model::message!("provider.yugabyte.coverage.statements_budget"));
        if rows.is_empty() {
            coverage.lacking(
                culprit_model::Capability::PgStatStatements,
                culprit_model::message!("provider.yugabyte.capability.statements.no_row"),
                None,
            );
            return None;
        }
    }
    if rows.iter().any(|row| row.text("id").is_none()) {
        coverage.recorded_message(
            &sources::WORKLOAD,
            culprit_model::SourceState::Unavailable,
            culprit_model::message!("provider.yugabyte.coverage.visibility_changed"),
        );
        coverage.lacking(
            culprit_model::Capability::PgStatStatements,
            culprit_model::message!("provider.yugabyte.capability.statements.visibility_changed"),
            Some(t!("provider.yugabyte.capability.statements.grant")),
        );
        return None;
    }
    let partial = session.notices() != before;
    let (after, after_owner) = observed_epochs(session, probe, coverage).await?;
    let point_owner = before_owner && after_owner && counter_set == after && !partial;
    if counter_set != after || partial {
        counter_set.complete = false;
        coverage
            .partial(&sources::WORKLOAD, culprit_model::message!("provider.yugabyte.coverage.contributors_changed"));
    }
    if !probe.cluster {
        let scope = match probe.node.as_deref() {
            Some(node) => culprit_model::message!("provider.yugabyte.coverage.node_scope", node = node),
            None => culprit_model::message!("provider.yugabyte.coverage.unknown_node_scope"),
        };
        coverage.note("YSQL scope", scope);
    }
    if let Some(role) = probe.statement_role {
        coverage.note(
            "YSQL role scope",
            culprit_model::message!("provider.yugabyte.coverage.role_scope", role = role.to_string()),
        );
    }
    let instruments = metric_settings(session, probe, coverage, profile).await;
    let mut queries = Vec::new();
    for r in &rows {
        if r.text("id").is_none() {
            coverage
                .partial(&sources::WORKLOAD, culprit_model::message!("provider.yugabyte.coverage.identities_hidden"));
            continue;
        }
        match decode_statement(r, instruments) {
            Ok(Some(mut query)) => {
                if point_owner
                    && let Some(identity) = culprit_yugabyte_knowledge::statements::grouped_identity(
                        r,
                        probe.oid,
                        probe.node.as_deref(),
                        probe.cluster,
                    )
                {
                    match crate::native::statements::temporary_work(r) {
                        Ok(work) => {
                            query.native_identity = Some(identity);
                            query.temporary_work = work;
                        }
                        Err(_) => coverage.partial(
                            &sources::WORKLOAD,
                            culprit_model::message!("provider.yugabyte.coverage.row_unreadable"),
                        ),
                    }
                }
                queries.push(query);
            }
            Ok(None) => {}
            Err(_) => coverage
                .partial(&sources::WORKLOAD, culprit_model::message!("provider.yugabyte.coverage.row_unreadable")),
        }
    }
    let start = if counter_set.epochs_known() {
        let mut at = counter_set.members.values().flatten();
        let first = at.next().cloned();
        first.filter(|first| at.all(|s| s == first))
    } else {
        None
    };
    let hours = start
        .as_ref()
        .and_then(|start| culprit_model::format::epoch_seconds(start.as_str()))
        .zip(culprit_model::format::epoch_seconds(&probe.now))
        .filter(|(start, end)| end >= start)
        .map(|(start, end)| (end - start) / 3600.0);
    let head = rows.first();
    coverage.delivered(culprit_model::Capability::PgStatStatements);
    Some(Workload {
        population: None,
        population_catalog: None,
        source: format!(
            "{}{}",
            if probe.cluster {
                "YSQL pg_stat_statements (cluster)".into()
            } else {
                format!("YSQL pg_stat_statements (node {})", probe.node.as_deref().unwrap_or("unknown"))
            },
            probe.statement_role.map(|role| format!("; role {role} only")).unwrap_or_default()
        ),
        kind: Some(WorkloadKind::StatementStats),
        windowed: false,
        log: None,
        window_start: start.map(String::from),
        window_end: Some(probe.now.clone()),
        window_hours: hours,
        total_time_ms: head.and_then(|r| r.number("all_ms")).unwrap_or(0.0),
        total_cpu_ms: None,
        total_executions: head.and_then(|r| r.number("all_calls")).unwrap_or(0.0),
        query_count: head.and_then(|r| r.number("all_queries")).unwrap_or(0.0),
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: vec![],
        source_label: Some(culprit_model::LocalizedText::new(culprit_model::message!(
            "model.workload.source.ysql",
            scope = if probe.cluster {
                "cluster"
            } else if probe.node.is_some() {
                "node"
            } else {
                "unknown"
            },
            node = probe.node.as_deref().unwrap_or_default(),
            limited = if probe.statement_role.is_some() { "yes" } else { "no" },
            role = probe.statement_role.map(|role| role.to_string()).unwrap_or_default()
        ))),
        counter_set: Some(counter_set),
    })
}

fn retries(row: &Columns<'_>) -> Result<RetryCounts> {
    RetryCounts::from_native(
        row.value("total_retries")?,
        row.value("conflict_retries")?,
        row.value("read_restart_retries")?,
    )
}

fn decode_statement(row: &Row, instruments: Instruments) -> Result<Option<QueryStat>> {
    let columns = Columns(row);
    let calls = columns.finite("calls")?;
    let elapsed = columns.finite("ms")?;
    let (Some(calls), Some(ms)) = (calls.filter(|n| *n > 0.0), elapsed) else { return Ok(None) };
    let mean = ms / calls;
    let counts = retries(&columns)?;
    let mut measurements = instruments.measurements(row);
    measurements.retries = counts.total;
    measurements.conflict_retries = counts.conflicts;
    measurements.read_restarts = counts.read_restarts;
    Ok(Some(QueryStat {
        id: columns.text("id")?.to_owned(),
        text: columns.value("text")?.unwrap_or_default().to_owned(),
        executions: calls,
        total_time_ms: ms,
        mean_time_ms: mean,
        max_time_ms: columns.finite("max_ms")?,
        stddev_time_ms: columns.finite("moment")?.map(|m| (m / calls - mean * mean).max(0.0).sqrt()),
        rows: columns.finite("rows")?,
        spread: Some(Spread { min_ms: columns.finite("min_ms")?, ..Default::default() }),
        costs: Some(measurements),
        native_identity: None,
        native_plan_identity: None,
        requests: None,
        resolved_write_target: None,
        query_hash: None,
        parameters: None,
        object_name: None,
        cpu_time_ms: None,
        logical_reads: None,
        physical_reads: None,
        temporary_work: None,
        first_seen: None,
        last_seen: None,
        plans: vec![],
        variant_family: None,
        plan: None,
        waits: vec![],
        waits_coverage: None,
        trend: None,
        rows_affected: None,
        plan_id: None,
        plan_history: None,
    }))
}

async fn metric_settings(
    session: &mut impl NoticeRead,
    probe: &Probe,
    coverage: &mut Coverage,
    profile: &culprit_model::Profile,
) -> Instruments {
    if !probe.cluster {
        coverage.recorded_message(
            &sources::COSTS,
            if probe.metrics && probe.rpc_metrics {
                culprit_model::SourceState::Collected
            } else {
                culprit_model::SourceState::Partial
            },
            culprit_model::message!("provider.yugabyte.coverage.native_flags"),
        );
        return Instruments { storage: probe.metrics, rpc: probe.rpc_metrics };
    }
    let Some(relation) = crate::global::configured(session, "pg_settings", profile).await.ok().flatten() else {
        coverage
            .partial(&sources::COSTS, culprit_model::message!("provider.yugabyte.coverage.costs_need_global_settings"));
        return Instruments::default();
    };
    let before = session.notices();
    let expected = crate::global::nodes_from(session).await;
    let result = query(session, &format!("SELECT server_uuid::text AS node,
        bool_or(name='yb_enable_pg_stat_statements_docdb_metrics' AND setting='on') AS metrics,
        bool_or(name='yb_enable_pg_stat_statements_rpc_stats' AND setting='on') AS rpc_metrics
        FROM {relation} WHERE name IN ('yb_enable_pg_stat_statements_docdb_metrics','yb_enable_pg_stat_statements_rpc_stats')
        GROUP BY server_uuid")).await;
    let rows = coverage.read_rows(&sources::COSTS, result).unwrap_or_default();
    let actual: Option<std::collections::BTreeSet<_>> = rows.iter().map(|r| node_id(&r.string("node"))).collect();
    let after = crate::global::nodes_from(session).await;
    let complete = expected
        .ok()
        .zip(after.ok())
        .zip(actual)
        .is_some_and(|((before, after), actual)| before == after && before == actual)
        && session.notices() == before
        && !rows.is_empty();
    if !complete {
        coverage
            .partial(&sources::COSTS, culprit_model::message!("provider.yugabyte.coverage.costs_settings_incomplete"));
        return Instruments::default();
    }
    let flags = Instruments {
        storage: rows.iter().all(|r| r.flag("metrics")),
        rpc: rows.iter().all(|r| r.flag("rpc_metrics")),
    };
    if !flags.storage || !flags.rpc {
        coverage.partial(&sources::COSTS, culprit_model::message!("provider.yugabyte.coverage.costs_partial"));
    }
    flags
}
