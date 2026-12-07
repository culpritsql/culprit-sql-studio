//! Driver execution for PostgreSQL workload collection and safe plan capture; SQL and decoders live in Knowledge.
use crate::{
    native::statements::{statements_base, statements_base_legacy},
    probe::{Probe, StatementsAccess},
    read::{QueryRead, query, query_one},
};
use culprit_model::{
    Error, ErrorCode, Result, WorkloadKind, catalog::Setting, i18n::Message, plan::PlanKind,
    snapshot_options::SnapshotOptions, workload::QueryFamily,
};
use culprit_pgwire_host::read::ArrayParameter;
use culprit_postgres_knowledge::scan::{PostgresStatement as QueryStat, PostgresWorkload as Workload};
use culprit_postgres_knowledge::statements::workload as knowledge;

pub use knowledge::{cast_typed_placeholders, leading_keyword, plannable};
#[cfg(test)]
use knowledge::{families_sql, query_stat};

pub(crate) struct CollectedWorkload {
    pub(crate) workload: Workload,
    pub(crate) plan_note: Option<Message>,
    /// Why no statement was planned, when the login may not plan here (`crate::trust`).
    pub(crate) plans_withheld: Option<Error>,
    pub(crate) families: Vec<QueryFamily>,
    /// pg_stat_statements' own counters (entries evicted since reset), surfaced as status settings.
    pub(crate) status: Vec<Setting>,
    /// Disk read/write time across all statements (zero unless track_io_timing is on).
    pub(crate) io_ms: f64,
}

pub(crate) async fn collect_workload(
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
) -> Result<Option<CollectedWorkload>> {
    let StatementsAccess::Usable { relation, info_relation, info, parallel_workers } = &probe.statements else {
        return Ok(None);
    };
    let base = statements_base(relation, probe.version_num, *parallel_workers);
    match collect_with_base(client, probe, options, &base, info_relation, info.as_deref()).await {
        // An extension left on its pre-13 column names after pg_upgrade.
        Err(e) if e.code == ErrorCode::InvalidInput && probe.version_num >= 130_000 => {
            collect_with_base(client, probe, options, &statements_base_legacy(relation), info_relation, info.as_deref())
                .await
        }
        other => other,
    }
}

async fn collect_with_base(
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
    base: &culprit_postgres_knowledge::statements::StatementsBase,
    info_relation: &culprit_postgres_knowledge::family::QuotedRelation,
    reset: Option<&str>,
) -> Result<Option<CollectedWorkload>> {
    let totals = query_one(client, &knowledge::totals_sql(base)).await?;
    let (total_ms, total_calls, count, io_ms) = knowledge::decode_totals(totals.as_ref());

    let (window_start, window_end, window_hours) = window(client, reset).await?;

    let session = &mut *client;
    let rows =
        culprit_postgres_knowledge::statements::acquire_ranked(base, options.top_queries, |sql, limit| async move {
            session.query(&sql, limit).await
        })
        .await?;
    let mut queries = rows.iter().map(knowledge::query_stat).collect::<Result<Vec<_>>>()?;
    // The text of each statement as this login ran it, when it did: the only text an elevated login plans, so what is
    // planned is what passed that check, never another role's copy of the same statement.
    let own: std::collections::HashMap<String, String> =
        rows.iter().filter_map(|r| Some((r.string("id"), r.text("own_query")?))).collect();
    let (plan_note, plans_withheld) = if probe.generic_plans() {
        match attach_plans(client, &mut queries, &own, probe, options.plans).await {
            Ok(note) => (note, None),
            Err(withheld) => (None, Some(withheld)),
        }
    } else {
        (None, None)
    };
    // Families and eviction counts are extras: a failure leaves them out, never the workload.
    let families = query_families(client, base).await.unwrap_or_default();
    let mut status = Vec::new();
    if reset.is_some()
        && let Ok(Some(row)) = query_one(client, &knowledge::dealloc_sql(info_relation)).await
        && let Some(setting) = knowledge::decode_dealloc_setting(&row)
    {
        status.push(setting);
    }

    Ok(Some(CollectedWorkload {
        workload: Workload {
            population: None,
            population_catalog: None,
            source_label: None,
            counter_set: None,
            history_inputs: Vec::new(),
            source: "pg_stat_statements".into(),
            kind: Some(WorkloadKind::StatementStats),
            windowed: false,
            window_start,
            window_end,
            window_hours,
            total_time_ms: total_ms,
            total_cpu_ms: None,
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
        status,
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
    base: &culprit_postgres_knowledge::statements::StatementsBase,
) -> Result<Vec<QueryFamily>> {
    Ok(query(client, &knowledge::families_sql(base)).await?.iter().map(knowledge::family_of).collect())
}

async fn attach_plans(
    client: &mut impl QueryRead,
    queries: &mut [QueryStat],
    own: &std::collections::HashMap<String, String>,
    probe: &Probe,
    budget: u32,
) -> Result<Option<Message>> {
    if probe.elevated {
        let owners = crate::trust::foreign_code(client).await?;
        if !owners.is_empty() {
            return Err(crate::trust::withheld(&owners));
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
    let (mut attempted, mut planned, mut others) = (0u32, 0u32, 0u32);
    for index in order {
        if attempted >= budget {
            break;
        }
        let text = if probe.elevated {
            match own.get(&queries[index].id) {
                Some(text) => text.as_str(),
                None => {
                    others += plannable(&queries[index].text).is_some() as u32;
                    continue;
                }
            }
        } else {
            queries[index].text.as_str()
        };
        let Some(statement) = plannable(text) else { continue };
        attempted += 1;
        let Some(json) = generic_plan_json(client, statement, probe).await else { continue };
        if let Ok(mut plan) = crate::wire::decode_plan(&json, PlanKind::Generic, statement, probe.owner) {
            crate::tables::fill(client, &mut plan).await;
            if plan
                .edit_portable(|plan| {
                    crate::native_plan::mark_generic(plan);
                    crate::native_plan::mark_planned_text(plan, &queries[index].id);
                    Ok(())
                })
                .is_err()
            {
                continue;
            }
            queries[index].plan = Some(plan);
            planned += 1;
        }
    }
    Ok(knowledge::plan_notes(planned, attempted, others))
}

async fn generic_plan_json(client: &mut impl QueryRead, statement: &str, probe: &Probe) -> Option<String> {
    let statement = culprit_model::sql::single_statement_for_grammar(statement, probe.owner.grammar()).ok()?;
    let (version_num, elevated) = (probe.version_num, probe.elevated);
    match crate::generic::plan_json(client, statement, version_num, elevated, &crate::wire::POLICY.plan).await {
        Ok(json) => Some(json),
        Err(_) => {
            let rewritten = cast_typed_placeholders(statement)?;
            let rewritten = culprit_model::sql::single_statement_for_grammar(&rewritten, probe.owner.grammar()).ok()?;
            crate::generic::plan_json(client, rewritten, version_num, elevated, &crate::wire::POLICY.plan).await.ok()
        }
    }
}

#[cfg(test)]
#[path = "workload/query_metrics_tests.rs"]
mod query_metrics_tests;

#[cfg(test)]
#[path = "workload/entry_identity_tests.rs"]
mod entry_identity_tests;
