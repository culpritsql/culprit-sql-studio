//! Workload collection and plan selection over one session. The driver owns the planner transaction.
use crate::scan::{PostgresStatement as QueryStat, PostgresWorkload as Workload};
use crate::statements::workload as knowledge;
use crate::{
    probe::{Probe, StatementsAccess},
    statements::{statements_base, statements_base_legacy},
};
use culprit_model::{
    Error, ErrorCode, Result, WorkloadKind, i18n::Message, plan::PlanKind, snapshot_options::SnapshotOptions,
    workload::QueryFamily,
};
use culprit_protocol::{
    CollectionStop,
    text_query::{ArrayParameter, QueryRead, query, query_one},
};

use knowledge::{MAX_SLOW_PLANS, cast_typed_placeholders, plannable};
#[cfg(test)]
use knowledge::{families_sql, query_stat};

pub struct CollectedWorkload {
    pub workload: Workload,
    pub plan_note: Option<Message>,
    /// Why no statement was planned, when the login may not plan here.
    pub plans_withheld: Option<Error>,
    pub families: Result<Vec<QueryFamily>>,
    /// Disk read/write time across all statements (zero unless track_io_timing is on).
    pub io_ms: f64,
}

pub async fn collect_workload(
    planner: &impl WorkloadPlanner,
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
) -> Result<Option<CollectedWorkload>> {
    let StatementsAccess::Usable { relation, info, parallel_workers } = &probe.statements else {
        return Ok(None);
    };
    let info = info.as_ref().ok().and_then(Option::as_ref);
    let base = statements_base(relation, probe.version_num, *parallel_workers);
    match collect_with_base(planner, client, probe, options, &base, info).await {
        // An extension left on its pre-13 column names after pg_upgrade.
        Err(e) if e.code == ErrorCode::InvalidInput && probe.version_num >= 130_000 => {
            collect_with_base(planner, client, probe, options, &statements_base_legacy(relation), info).await
        }
        other => other,
    }
}

async fn collect_with_base(
    planner: &impl WorkloadPlanner,
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
    base: &crate::statements::StatementsBase,
    info: Option<&crate::probe::StatementInfo>,
) -> Result<Option<CollectedWorkload>> {
    let totals = query_one(client, &knowledge::totals_sql(base)).await?;
    let (total_ms, total_calls, count, io_ms) = knowledge::decode_totals(totals.as_ref());

    let (window_start, window_end, window_hours) = window(client, info.map(|sample| sample.reset_at.as_str())).await?;

    let session = &mut *client;
    let rows = crate::statements::acquire_ranked(base, options.top_queries, |sql, limit| async move {
        session.query(&sql, limit).await
    })
    .await?;
    let mut queries = rows.iter().map(knowledge::query_stat).collect::<Result<Vec<_>>>()?;
    // The text of each statement as this login ran it, when it did: the only text an elevated login plans, so what is
    // planned is what passed that check, never another role's copy of the same statement.
    let own: std::collections::HashMap<String, String> =
        rows.iter().filter_map(|r| Some((r.string("id"), r.text("own_query")?))).collect();
    let (plan_note, plans_withheld) = if probe.generic_plans() {
        match attach_plans(planner, client, &mut queries, &own, probe, options.plans).await {
            Ok(note) => (note, None),
            Err(e) if stops_scan(&e) => return Err(e),
            Err(withheld) => (None, Some(withheld)),
        }
    } else {
        (None, None)
    };
    let families = query_families(client, base).await;
    Ok(Some(CollectedWorkload {
        workload: Workload {
            population: None,
            population_catalog: None,
            source_label: None,
            counter_set: None,
            eviction_rounds: info.and_then(|sample| sample.eviction_rounds),
            history_inputs: Vec::new(),
            source: "pg_stat_statements".into(),
            kind: Some(WorkloadKind::StatementStats),
            windowed: false,
            window_start,
            window_end,
            window_hours,
            total_time_ms: total_ms,
            total_cpu_ms: None,
            recorded_totals: None,
            contributors: None,
            total_executions: total_calls,
            query_count: count,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            log: None,
        },
        plan_note,
        plans_withheld,
        families,
        io_ms,
    }))
}

async fn window(
    client: &mut impl QueryRead,
    reset: Option<&str>,
) -> Result<(Option<String>, Option<String>, Option<f64>)> {
    let row = match reset {
        Some(reset) => {
            let reset = knowledge::validated_reset(reset)?;
            client
                .query_array_rows(&knowledge::window_sql_with_reset(), ArrayParameter::Text(vec![reset]), 1)
                .await?
                .into_iter()
                .next()
        }
        None => query_one(client, &knowledge::window_sql_without_reset()).await?,
    };
    Ok(knowledge::decode_window(row.as_ref()))
}

async fn query_families(
    client: &mut impl QueryRead,
    base: &crate::statements::StatementsBase,
) -> Result<Vec<QueryFamily>> {
    Ok(query(client, &knowledge::families_sql(base)).await?.iter().map(knowledge::family_of).collect())
}

async fn attach_plans(
    planner: &impl WorkloadPlanner,
    client: &mut impl QueryRead,
    queries: &mut [QueryStat],
    own: &std::collections::HashMap<String, String>,
    probe: &Probe,
    budget: u32,
) -> Result<Option<Message>> {
    if probe.owner.id() != culprit_postgres_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    if probe.elevated {
        let owners = crate::family::session::foreign_code(client).await?;
        if !owners.is_empty() {
            return Err(crate::family::session::withheld(&owners));
        }
        // Before 14 pg_stat_statements can't tell a statement the login ran from one run inside a function on its
        // behalf (no toplevel): with track = all, another role's trigger code is recorded as this login's own.
        if probe.version_num < 140_000 {
            let track = query_one(client, knowledge::TRACK_SETTING_SQL)
                .await?
                .and_then(|r| r.text("track"))
                .unwrap_or_default();
            if track.eq_ignore_ascii_case("all") {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    culprit_model::message!("provider.postgres.plans.track_all"),
                )
                .with_hint(culprit_model::message!("provider.postgres.plans.track_all_hint")));
            }
        }
    }
    let mut order: Vec<usize> = (0..queries.len()).collect();
    order.sort_by(|a, b| queries[*b].total_time_ms.total_cmp(&queries[*a].total_time_ms));
    let mut notes = knowledge::PlanCounts::default();
    for index in order {
        if notes.attempted + notes.slow >= budget || notes.slow >= MAX_SLOW_PLANS {
            break;
        }
        let text = if probe.elevated {
            match own.get(&queries[index].id) {
                Some(text) => text.as_str(),
                None => {
                    notes.others += plannable(&queries[index].text).is_some() as u32;
                    continue;
                }
            }
        } else {
            queries[index].text.as_str()
        };
        let Some(statement) = plannable(text) else { continue };
        let json = match generic_plan_json(planner, client, statement, probe).await {
            Err(error) if ran_out_of_time(&error) => {
                notes.slow += 1;
                continue;
            }
            read => read?,
        };
        notes.attempted += 1;
        let Some(json) = json else { continue };
        if let Ok(mut plan) = crate::plan_capture::parse(&json, PlanKind::Generic, Some(statement)) {
            notes.without_table_sizes += !crate::plan_tables::fill(client, &mut plan).await as u32;
            if plan
                .edit_portable(|plan| {
                    crate::plan_capture::mark_generic(plan);
                    crate::plan_capture::mark_planned_text(plan, &queries[index].id);
                    Ok(())
                })
                .is_err()
            {
                continue;
            }
            queries[index].plan = Some(plan);
            notes.planned += 1;
        }
    }
    Ok(notes.message())
}

/// Run exactly one explain and release every temporary resource before returning.
#[async_trait::async_trait]
pub trait WorkloadPlanner: Sync {
    async fn plan<R: QueryRead>(&self, client: &mut R, statement: &str, version: u32, elevated: bool)
    -> Result<String>;
}

/// The scan can't go on: somebody cancelled it, or a statement may still run. A statement that ran out of time has
/// stopped, and the next read gets a new connection if that one is gone.
pub(super) fn stops_scan(error: &Error) -> bool {
    matches!(CollectionStop::from_error(error), CollectionStop::Cancelled | CollectionStop::CancellationUnconfirmed)
}

fn ran_out_of_time(error: &Error) -> bool {
    CollectionStop::from_error(error) == CollectionStop::TimedOut
}

async fn generic_plan_json(
    planner: &impl WorkloadPlanner,
    client: &mut impl QueryRead,
    statement: &str,
    probe: &Probe,
) -> Result<Option<String>> {
    let grammar = probe.owner.grammar();
    let Ok(statement) = culprit_model::sql::single_statement_for_grammar(statement, grammar) else {
        return Ok(None);
    };
    let (version, elevated) = (probe.version_num, probe.elevated);
    match planner.plan(client, statement, version, elevated).await {
        Ok(json) => return Ok(Some(json)),
        Err(error) if stops_scan(&error) || ran_out_of_time(&error) => return Err(error),
        Err(error) if !matches!(error.code, ErrorCode::InvalidInput | ErrorCode::QueryFailed) => return Ok(None),
        Err(_) => {}
    }
    let Some(rewritten) = cast_typed_placeholders(statement) else {
        return Ok(None);
    };
    let Ok(rewritten) = culprit_model::sql::single_statement_for_grammar(&rewritten, grammar) else {
        return Ok(None);
    };
    match planner.plan(client, rewritten, version, elevated).await {
        Ok(json) => Ok(Some(json)),
        Err(error) if stops_scan(&error) || ran_out_of_time(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "workload/query_metrics_tests.rs"]
mod query_metrics_tests;

#[cfg(test)]
#[path = "workload/entry_identity_tests.rs"]
mod entry_identity_tests;
