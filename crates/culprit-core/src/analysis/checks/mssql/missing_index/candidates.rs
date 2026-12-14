//! Project current SQL Server catalog parents and admitted statement plans into the optimizer's checks.
use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::statement_handle::{check_query_plan_view, same_statement};
use culprit_model::{catalog::MissingIndex, engine_access::CheckPlans, workload::QueryStat};
use culprit_mssql::optimizer_requests::{Candidate, workload::RequestWorkload};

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
pub(super) fn request_workload<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    snapshot: &'a Snapshot,
    plans: CheckPlans<'_>,
) -> RequestWorkload<'a, QueryStat<P, C, V, W>> {
    RequestWorkload::observe(&snapshot.server.database, queries, |position, query| {
        let original = snapshot.queries().get(position).filter(|original| same_statement(query, original))?;
        let plan = check_query_plan_view(original, Some(plans))?.wire().portable();
        (plan.engine == culprit_mssql::ID).then_some(plan.index_hints.as_slice())
    })
}

#[cfg(test)]
mod tests {
    use super::request_workload;
    use culprit_model::plan::PlanIndexHint;
    use culprit_portable_roster::engine_ids;

    fn optimizer_workload(hash: &str) -> (crate::SnapshotDraft, culprit_mssql::optimizer_requests::Candidate) {
        let mut snapshot = crate::analysis::waits::snapshot_with(engine_ids::MSSQL);
        let mut request = snapshot.missing_indexes[0].clone();
        request.schema = "shop".into();
        request.table = "orders".into();
        request.equality = vec!["channel".into()];
        request.inequality.clear();
        request.query_hashes = vec![hash.into()];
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

    fn channel_index(
        snapshot: &crate::SnapshotDraft,
        request: &culprit_mssql::optimizer_requests::Candidate,
    ) -> culprit_model::catalog::IndexStat {
        let mut index = snapshot.indexes[0].base.clone();
        index.schema = request.schema.clone();
        index.table = request.table.clone();
        index.columns = vec!["channel".to_owned()];
        index.is_disabled = false;
        index
    }

    #[test]
    fn filtered_advice_cannot_assemble_a_parameter_proof_from_different_statements() {
        use culprit_mssql::optimizer_index_check::FilteredIndex;
        let (snapshot, mut request) = optimizer_workload("abc");
        request.equality.extend(["active".to_owned(), "expired".to_owned()]);
        let mut index = channel_index(&snapshot, &request);
        index.filter = Some("[active] = 1 AND [expired] = 0".into());
        index.filter_facts = None;
        let query = |position: usize, predicate: &str| {
            let mut query = snapshot.queries()[position].clone();
            query.text = format!("select channel from shop.orders where channel = @channel and {predicate}");
            query
        };
        let complete = query(0, "active = @active and expired = @expired");
        let active = query(1, "active = @active");
        let expired = query(2, "expired = @expired");
        let serves = |linked: &[&crate::QueryStat]| {
            FilteredIndex::for_request(&request, std::iter::once(&index), None, linked).is_some()
        };
        assert!(serves(&[&complete]));
        assert!(!serves(&[]));
        for linked in [[&active, &expired], [&complete, &active], [&expired, &complete]] {
            assert!(!serves(&linked), "all named queries must pass the complete predicate as parameters");
        }
    }

    #[test]
    fn empty_or_detached_predicate_facts_cannot_authorize_filtered_advice() {
        use culprit_mssql::optimizer_index_check::FilteredIndex;
        let (snapshot, mut request) = optimizer_workload("abc");
        let mut index = channel_index(&snapshot, &request);
        index.filter = Some("[active] = ?".into());
        index.filter_facts = Some(culprit_model::catalog::IndexFilterFacts {
            fingerprint: "filter:retained".into(),
            matching_queries: Vec::new(),
            equalities: Some(Vec::new()),
        });
        let mut query = snapshot.queries()[0].clone();
        query.text = "select channel from shop.orders where channel = @channel and active = @active".into();
        let serves = |request: &culprit_mssql::optimizer_requests::Candidate,
                      index: &culprit_model::catalog::IndexStat| {
            FilteredIndex::for_request(request, std::iter::once(index), None, &[&query]).is_some()
        };
        assert!(!serves(&request, &index));
        request.equality.push("active".into());
        index.filter_facts.as_mut().unwrap().equalities = Some(vec![("active".into(), "?".into())]);
        assert!(serves(&request, &index), "the redacted literal keeps the typed predicate");
        index.filter = None;
        assert!(!serves(&request, &index), "an unfiltered definition cannot inherit an old predicate");
    }

    #[test]
    fn repeated_optimizer_lookups_share_one_admission_and_preserve_original_statement_order() {
        let (mut snapshot, candidate) = optimizer_workload("abc");
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries[1].query_hash = Some("abc".into());
        let mut admissions = Vec::new();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        let workload = culprit_mssql::optimizer_requests::workload::RequestWorkload::observe(
            &snapshot.server.database,
            snapshot.queries(),
            |position, query| {
                admissions.push(position);
                Some(crate::analysis::support::check_query_plan(query, Some(plans))?.wire().index_hints.as_slice())
            },
        );
        let rows = snapshot.queries();
        for _ in 0..3 {
            let linked = workload.asking(&candidate);
            assert_eq!(
                linked.iter().map(|query| &query.id).collect::<Vec<_>>(),
                [&rows[1].id, &rows[2].id, &rows[0].id]
            );
        }
        assert_eq!(admissions, (0..rows.len()).collect::<Vec<_>>());
    }

    #[test]
    fn a_reordered_statement_cannot_borrow_a_native_plan_hint_by_ordinal() {
        let (snapshot, candidate) = optimizer_workload("abc");
        let pair = snapshot.checked_pair().unwrap();
        let mut reordered = pair.base().queries().to_vec();
        reordered.swap(0, 1);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        let matches = request_workload(&reordered, &snapshot, plans).asking(&candidate);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].id, snapshot.queries()[2].id);
    }

    #[test]
    fn a_missing_hash_cannot_attribute_an_optimizer_request_to_an_unrelated_statement() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        for hash in ["", "  ", culprit_model::REDACTED_PLACEHOLDER] {
            let (mut snapshot, candidate) = optimizer_workload(hash);
            let queries = &mut snapshot.workload.as_mut().unwrap().queries;
            queries[2].query_hash = Some(hash.into());
            queries[2].plan = None;
            let linked = request_workload(snapshot.queries(), &snapshot, plans).asking(&candidate);
            assert_eq!(linked.len(), 1, "{hash:?} cannot be a workload identity");
            assert_eq!(linked[0].id, snapshot.queries()[0].id, "keep the independently admitted plan");
        }
    }

    #[test]
    fn a_foreign_plan_hint_cannot_link_a_local_optimizer_request() {
        let (snapshot, candidate) = optimizer_workload("abc");
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        for (database, local) in [(snapshot.server.database.as_str(), true), ("other_database", false)] {
            let mut observed = snapshot.clone();
            let query = &mut observed.workload.as_mut().unwrap().queries[0];
            crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
                plan.index_hints[0].target.as_mut().unwrap().catalog =
                    Some(culprit_model::SqlIdent::new(database).unwrap());
            });
            let pair = observed.checked_pair().unwrap();
            let native = request_workload(observed.queries(), &observed, plans).asking(&candidate);
            let portable = request_workload(pair.base().queries(), &observed, plans).asking(&candidate);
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
        let (snapshot, candidate) = optimizer_workload("abc");
        let pair = snapshot.checked_pair().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        let native = request_workload(snapshot.queries(), &snapshot, plans).asking(&candidate);
        let portable = request_workload(pair.base().queries(), &snapshot, plans).asking(&candidate);
        let expected = [&snapshot.queries()[2].id, &snapshot.queries()[0].id];
        assert_eq!(native.iter().map(|query| &query.id).collect::<Vec<_>>(), expected);
        assert_eq!(portable.iter().map(|query| &query.id).collect::<Vec<_>>(), expected);

        let other = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let excluded = culprit_model::CheckEngines::Admitted(&other).plans();
        let linked = request_workload(pair.base().queries(), &snapshot, excluded).asking(&candidate);
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0].id, snapshot.queries()[2].id);
    }
}
