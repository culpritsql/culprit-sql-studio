//! Project current SQL Server catalog parents and admitted statement plans into the optimizer's checks.
use super::check_query_plan;
use crate::SnapshotDraft as Snapshot;
use culprit_model::{catalog::MissingIndex, engine_access::CheckPlans, workload::QueryStat};
use culprit_mssql::optimizer_requests::Candidate;

pub(crate) fn permits_table_advice(snapshot: &Snapshot, schema: &str, name: &str) -> bool {
    culprit_mssql::optimizer_requests::permits_table_advice(
        &snapshot.sources,
        crate::facts::mssql::indexed_views(snapshot),
        snapshot.tables.iter().map(|table| (table.schema.as_str(), table.name.as_str())),
        schema,
        name,
    )
}

pub(super) fn admitted_requests(snapshot: &Snapshot) -> impl Iterator<Item = &MissingIndex> {
    snapshot
        .missing_indexes
        .iter()
        .filter(move |request| permits_table_advice(snapshot, &request.schema, &request.table))
}

pub(crate) fn merge_candidates(snapshot: &Snapshot) -> Vec<Candidate> {
    culprit_mssql::optimizer_requests::merge_candidates(admitted_requests(snapshot))
}

/// Keep the position of each query from the paired workload when consulting native plans.
pub(super) fn asking_queries<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    snapshot: &'a Snapshot,
    candidate: &Candidate,
    plans: CheckPlans<'_>,
) -> Vec<&'a QueryStat<P, C, V, W>> {
    candidate.linked_queries(&snapshot.server.database, queries, |position| {
        let query = snapshot.queries().get(position)?;
        Some(check_query_plan(query, Some(plans))?.wire().index_hints.as_slice())
    })
}

#[cfg(test)]
mod tests {
    use super::asking_queries;
    use culprit_model::plan::PlanIndexHint;
    use culprit_portable_roster::engine_ids;

    fn optimizer_workload() -> (crate::SnapshotDraft, culprit_mssql::optimizer_requests::Candidate) {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine_ids::MSSQL);
        let mut request = snapshot.missing_indexes[0].clone();
        request.schema = "shop".into();
        request.table = "orders".into();
        request.equality = vec!["channel".into()];
        request.inequality.clear();
        request.query_hashes = vec!["abc".into()];
        request.seeks = 40.0;
        request.avg_impact_pct = 80.0;
        let candidate = culprit_mssql::optimizer_requests::merge_candidates([&request]).pop().unwrap();

        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        let mut plan = queries.iter().find_map(|query| query.plan.clone()).unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.index_hints = vec![PlanIndexHint {
                target: crate::analysis::plan_fixture::relation("shop.orders"),
                equality: vec![culprit_model::SqlIdent::new("channel").unwrap()],
                inequality: Vec::new(),
                include: Vec::new(),
                impact_pct: 80.0,
            }];
        });
        for (position, query) in queries.iter_mut().enumerate() {
            query.query_hash = (position == 2).then(|| "ABC".into());
            query.plan = matches!(position, 0 | 2).then(|| plan.clone());
        }

        (snapshot, candidate)
    }

    #[test]
    fn a_foreign_plan_hint_cannot_link_a_local_optimizer_request() {
        let (snapshot, candidate) = optimizer_workload();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        for (database, local) in [(snapshot.server.database.as_str(), true), ("other_database", false)] {
            let mut observed = snapshot.clone();
            let query = &mut observed.workload.as_mut().unwrap().queries[0];
            crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
                plan.index_hints[0].target.as_mut().unwrap().catalog =
                    Some(culprit_model::SqlIdent::new(database).unwrap());
            });
            let pair = observed.checked_pair().unwrap();
            let native = asking_queries(observed.queries(), &observed, &candidate, plans);
            let portable = asking_queries(pair.base().queries(), &observed, &candidate, plans);
            let mut expected = vec![&observed.queries()[2].id];
            if local {
                expected.push(&observed.queries()[0].id);
            }
            assert_eq!(native.iter().map(|query| &query.id).collect::<Vec<_>>(), expected, "{database}");
            assert_eq!(portable.iter().map(|query| &query.id).collect::<Vec<_>>(), expected, "{database}");
        }
    }

    #[test]
    fn native_and_paired_rows_link_hashes_first_and_only_admitted_plan_hints_once() {
        let (snapshot, candidate) = optimizer_workload();
        let pair = snapshot.checked_pair().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let native = asking_queries(snapshot.queries(), &snapshot, &candidate, plans);
        let portable = asking_queries(pair.base().queries(), &snapshot, &candidate, plans);
        let expected = [&snapshot.queries()[2].id, &snapshot.queries()[0].id];
        assert_eq!(native.iter().map(|query| &query.id).collect::<Vec<_>>(), expected);
        assert_eq!(portable.iter().map(|query| &query.id).collect::<Vec<_>>(), expected);

        let other = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let excluded = crate::CheckEngines::Admitted(&other).plans();
        let linked = asking_queries(pair.base().queries(), &snapshot, &candidate, excluded);
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].id, snapshot.queries()[2].id);
    }
}
