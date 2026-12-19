//! Rank once for query rows, statement definitions and the trend population.
use super::*;
/// At most this many of them join the workload beyond its top queries, the most run first.
const MAX_ASKERS: usize = 20;

/// The heaviest queries by time, plus the heaviest by CPU, reads and executions so chatty and IO-bound queries are not crowded out.
pub(super) fn select_top(all: &[QueryAgg], limit: usize) -> Vec<&QueryAgg> {
    if limit == 0 {
        return Vec::new();
    }
    let by = |f: &dyn Fn(&QueryAgg) -> f64| {
        let mut v: Vec<&QueryAgg> = all.iter().collect();
        v.sort_by(|a, b| f(b).total_cmp(&f(a)));
        v
    };
    let by_time = by(&|q| q.total_ms());
    let by_cpu = by(&|q| q.sum(|p| p.cpu_ms));
    let by_reads = by(&|q| q.sum(|p| p.reads));
    let by_executions = by(&|q| q.executions());

    let secondary = limit.div_ceil(6);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<&QueryAgg> = Vec::new();
    let quotas: [(&[&QueryAgg], usize); 5] = [
        (&by_time, limit.div_ceil(2)),
        (&by_cpu, secondary),
        (&by_reads, secondary),
        (&by_executions, secondary),
        (&by_time, limit),
    ];
    for (list, quota) in quotas {
        for q in list.iter().take(quota) {
            if out.len() >= limit {
                break;
            }
            if seen.insert(q.query_id.as_str()) {
                out.push(q);
            }
        }
    }
    out.sort_by(|a, b| b.total_ms().total_cmp(&a.total_ms()));
    out
}

pub(super) fn aggregate_runtime(
    rows: Vec<crate::query_store::reads::runtime::PlanSummary>,
) -> culprit_model::Result<Vec<QueryAgg>> {
    let mut by_query: BTreeMap<String, QueryAgg> = BTreeMap::new();
    for row in rows {
        let query_id = row.identity.query_id.clone();
        let entry = by_query.entry(query_id.clone()).or_insert_with(|| QueryAgg {
            query_id,
            identity: Some(row.identity.clone()),
            plans: Vec::new(),
        });
        if entry.identity.as_ref() != Some(&row.identity) || entry.plans.iter().any(|plan| plan.plan_id == row.plan_id)
        {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        entry.plans.push(PlanAgg::from_query_store(row));
    }
    Ok(by_query.into_values().collect())
}

pub(super) fn select_queries<'a>(all: &'a [QueryAgg], limit: usize, askers: Option<&Requesters>) -> Vec<&'a QueryAgg> {
    let mut selected = select_top(all, limit);
    let Some(askers) = askers else { return selected };
    let mut extra = all
        .iter()
        .filter(|query| {
            askers.contains(&query.query_id) && !selected.iter().any(|selected| selected.query_id == query.query_id)
        })
        .collect::<Vec<_>>();
    extra.sort_by(|a, b| b.executions().total_cmp(&a.executions()).then_with(|| a.query_id.cmp(&b.query_id)));
    selected.extend(extra.into_iter().take(MAX_ASKERS));
    selected
}

pub(in crate::query_store::reads) fn population_trend_queries(
    summaries: &[crate::query_store::reads::runtime::PlanSummary],
    top_queries: usize,
    askers: Option<&Requesters>,
) -> culprit_model::Result<Vec<String>> {
    let mut populations = BTreeMap::new();
    for summary in summaries {
        populations.entry(summary.population).or_insert_with(Vec::new).push(summary.clone());
    }
    let mut ids = std::collections::BTreeSet::new();
    for summaries in populations.into_values() {
        let all = aggregate_runtime(summaries)?;
        for query in select_queries(&all, top_queries, askers).into_iter().take(TREND_QUERIES) {
            ids.insert(query.query_id.clone());
        }
    }
    Ok(ids.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{NativeRow, Val};

    #[test]
    fn only_distinct_extras_join_the_primary_selection_in_stable_execution_order() {
        let mut queries = (1..=24)
            .map(|id| QueryAgg {
                query_id: id.to_string(),
                plans: vec![PlanAgg {
                    total_ms: if id == 1 { 100.0 } else { 1.0 },
                    executions: if id == 24 { 300.0 } else { 1.0 },
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let rows = (1..=24).map(|id| NativeRow::of(&[("query_id", Val::Int(id))])).collect();
        let candidates = Requesters::decode(Ok(rows)).unwrap();
        let ids = |queries: &[QueryAgg]| {
            select_queries(queries, 1, Some(&candidates))
                .into_iter()
                .map(|query| query.query_id.clone())
                .collect::<Vec<_>>()
        };
        let selected = ids(&queries);
        assert_eq!(selected.len(), 21);
        assert_eq!(&selected[..2], ["1", "24"]);
        queries.reverse();
        assert_eq!(ids(&queries), selected);
        assert_eq!(select_queries(&queries, 1, None).len(), 1);
    }
}
