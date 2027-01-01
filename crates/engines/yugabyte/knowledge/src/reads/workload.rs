use crate::row::Columns;
use crate::scan::{YugabyteStatement as QueryStat, YugabyteWorkload as Workload};
use crate::statement_metrics::Instruments;
use crate::{
    DocdbRead, YugabyteRow,
    docdb::{StatementEpochSource, statement_epochs_sql},
};
use crate::{
    reads::probe::{Probe, node_id},
    scan_sources as sources,
};
use culprit_model::{
    Coverage, ErrorDetail, Result, WorkloadKind,
    workload::{CounterScope, CounterSet, Spread},
};
use culprit_protocol::text_query::{NoticeRead, Row, query, query_bounded};
use std::collections::BTreeMap;
#[cfg(test)]
mod tests;

fn no_epochs(probe: &Probe) -> CounterSet {
    let scope = if probe.cluster { CounterScope::Cluster } else { CounterScope::Node };
    CounterSet { scope, members: BTreeMap::new(), complete: false }
}

async fn epochs(session: &mut impl NoticeRead, probe: &Probe, coverage: &mut Coverage) -> Result<(CounterSet, bool)> {
    let mut result = no_epochs(probe);
    let relation = if probe.cluster {
        let found = match crate::reads::global::configured_name(session, "pg_stat_statements_info").await {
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
            node: probe.own_node(),
            info_schema: probe.statement_info.then(|| probe.statement_schema.as_deref().unwrap_or("pg_catalog")),
        }
    };
    let sql = statement_epochs_sql(source)?;
    let mut local_owner = false;
    let response = match query(session, &sql).await {
        Err(error) if terminal(&error) => return Err(error),
        response => response,
    };
    if let Some(rows) = coverage.read_rows(&DocdbRead::CounterEpochs.source(), response) {
        result.complete = session.notices() == before;
        local_owner = !probe.cluster
            && rows.len() == 1
            && probe.node.as_deref().and_then(crate::statements::node_member).is_some()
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
            match query(session, crate::probe::SERVER_NODES_SQL).await {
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

/// None when a read was stopped. It costs the start of the counters, never the statements.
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
    relation: &crate::family::QuotedRelation,
    top: u32,
) -> culprit_model::Result<(Vec<Row>, bool)> {
    let columns = crate::reads::native::statements::columns(session, relation).await?;
    crate::statements::acquire_ranked(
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

pub async fn read(
    session: &mut impl NoticeRead,
    probe: &Probe,
    top: u32,
    coverage: &mut Coverage,
    profile: &culprit_model::Profile,
) -> Option<Workload> {
    if !probe.statements {
        coverage.recorded(
            &sources::WORKLOAD,
            culprit_model::SourceState::Unavailable,
            culprit_model::message!("provider.yugabyte.coverage.statements_unavailable"),
        );
        coverage.lacking(
            culprit_model::Capability::StatementStats,
            culprit_model::message!("provider.yugabyte.capability.statements.unavailable"),
            Some(culprit_model::message!("provider.yugabyte.capability.statements.enable")),
        );
        return None;
    }
    if probe.cluster {
        coverage.read(&sources::WORKLOAD, crate::reads::global::nodes_from(session).await)?;
    }
    let opening = observed_epochs(session, probe, coverage).await;
    let relation = coverage.read(
        &sources::WORKLOAD,
        crate::statements::statement_relation(probe.cluster, probe.statement_schema.as_deref(), profile),
    )?;
    let before = session.notices();
    let result = statement_rows(session, probe, &relation, top).await;
    let truncated = result.as_ref().is_ok_and(|(_, truncated)| *truncated);
    let rows = coverage.read_rows(&sources::WORKLOAD, result.map(|(rows, _)| rows))?;
    if truncated {
        coverage.partial(&sources::WORKLOAD, culprit_model::message!("provider.yugabyte.coverage.statements_budget"));
        if rows.is_empty() {
            coverage.lacking(
                culprit_model::Capability::StatementStats,
                culprit_model::message!("provider.yugabyte.capability.statements.no_row"),
                None,
            );
            return None;
        }
    }
    if rows.iter().any(|row| row.text("id").is_none()) {
        coverage.recorded(
            &sources::WORKLOAD,
            culprit_model::SourceState::Unavailable,
            culprit_model::message!("provider.yugabyte.coverage.visibility_changed"),
        );
        coverage.lacking(
            culprit_model::Capability::StatementStats,
            culprit_model::message!("provider.yugabyte.capability.statements.visibility_changed"),
            Some(culprit_model::message!("provider.yugabyte.capability.statements.grant")),
        );
        return None;
    }
    let partial = session.notices() != before;
    let closing = observed_epochs(session, probe, coverage).await;
    let known = opening.is_some() && closing.is_some();
    let steady = known && opening.as_ref().map(|(set, _)| set) == closing.as_ref().map(|(set, _)| set) && !partial;
    let point_owner = steady && [&opening, &closing].into_iter().flatten().all(|(_, owner)| *owner);
    let mut counter_set = opening.or(closing).map_or_else(|| no_epochs(probe), |(set, _)| set);
    if !steady {
        counter_set.complete = false;
        let message = if known || partial {
            culprit_model::message!("provider.yugabyte.coverage.contributors_changed")
        } else {
            culprit_model::message!("provider.yugabyte.coverage.epochs_incomplete")
        };
        coverage.partial(&sources::WORKLOAD, message);
    }
    if !probe.cluster {
        let scope = match probe.node.as_deref() {
            Some(node) => culprit_model::message!("provider.yugabyte.coverage.node_scope", node = node),
            None => culprit_model::message!("provider.yugabyte.coverage.unknown_node_scope"),
        };
        coverage.note("YSQL scope", scope);
        if let Some(never) = probe.no_global_views() {
            coverage.note("YSQL scope", never);
        }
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
                    && let Some(identity) =
                        crate::statements::grouped_identity(r, probe.oid, probe.node.as_deref(), probe.cluster)
                {
                    match crate::reads::native::statements::temporary_work(r) {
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
    coverage.delivered(culprit_model::Capability::StatementStats);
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
        recorded_totals: None,
        contributors: None,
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
            scope = culprit_model::i18n::MessageValue::keyword(if probe.cluster {
                "cluster"
            } else if probe.node.is_some() {
                "node"
            } else {
                "unknown"
            }),
            node = probe.node.as_deref().unwrap_or_default(),
            limited =
                culprit_model::i18n::MessageValue::keyword(if probe.statement_role.is_some() { "yes" } else { "no" }),
            role = probe.statement_role.map(|role| role.to_string()).unwrap_or_default()
        ))),
        counter_set: Some(counter_set),
        eviction_rounds: None,
    })
}

fn decode_statement(row: &Row, instruments: Instruments) -> Result<Option<QueryStat>> {
    let columns = Columns(row);
    let calls = columns.finite("calls")?;
    let elapsed = columns.finite("ms")?;
    let (Some(calls), Some(ms)) = (calls.filter(|n| *n > 0.0), elapsed) else { return Ok(None) };
    let mean = ms / calls;
    let measurements = instruments.measurements(row)?;
    Ok(Some(QueryStat {
        recompile_on_execution: None,
        text_is_cut: false,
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
        statement: None,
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
        coverage.recorded(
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
    let relation = match crate::reads::global::configured(session, "pg_settings", profile).await {
        Ok(Some(relation)) => relation,
        Ok(None) | Err(_) => {
            coverage.partial(
                &sources::COSTS,
                culprit_model::message!("provider.yugabyte.coverage.costs_need_global_settings"),
            );
            return Instruments::default();
        }
    };
    let before = session.notices();
    let expected = crate::reads::global::nodes_from(session).await;
    let result = query(session, &crate::statements::global_metric_settings_sql(&relation)).await;
    let rows = coverage.read_rows(&sources::COSTS, result).unwrap_or_default();
    let actual: Option<std::collections::BTreeSet<_>> = rows.iter().map(|r| node_id(&r.string("node"))).collect();
    let after = crate::reads::global::nodes_from(session).await;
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
