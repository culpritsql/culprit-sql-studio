//! Which statements ask for an index that the optimizer wants, and which of them may prove that a filter applies.

use culprit_check_kit::{
    index_findings::links::CatalogLinks,
    statement_handle::admitted_plans,
    test_support::{FixtureScan, ScanFixture, counted_for, plan_of, profile, step},
};
use culprit_model::{
    CheckPlans, CounterStart, REDACTED_PLACEHOLDER, ResolvedServer, Roster, SqlIdent,
    catalog::{IndexFilterFacts, IndexStat, MissingIndex},
    plan::{NodeKind, PlanIndexHint, PortablePlan},
    workload::QueryStat,
};
use culprit_mssql_portable::plan::MssqlPlanFacts;

use super::{healthy, queries::OneIndex};
use crate::{
    optimizer_index_check::{FilteredIndex, advisor},
    optimizer_requests::{Candidate, merge_candidates, observations::OptimizerInputs, workload::RequestWorkload},
};

fn request(hash: &str) -> MissingIndex {
    MissingIndex {
        schema: "app".into(),
        table: "orders".into(),
        equality: vec!["channel".into()],
        inequality: Vec::new(),
        include: Vec::new(),
        seeks: 40.0,
        scans: 0.0,
        avg_query_cost: 10.0,
        avg_impact_pct: 80.0,
        last_used: None,
        query_hashes: vec![hash.into()],
    }
}

/// A plan that asks for the same index, on the table of this database.
fn asking_plan(database: Option<&str>) -> PortablePlan {
    let mut plan = plan_of(crate::ID, step(NodeKind::Scan, 1.0), "app", "orders");
    let mut target = plan.root.names.relation.clone().unwrap();
    target.catalog = database.map(|name| SqlIdent::new(name).unwrap());
    plan.index_hints = vec![PlanIndexHint {
        target: Some(target),
        equality: vec![SqlIdent::new("channel").unwrap()],
        inequality: Vec::new(),
        include: Vec::new(),
        impact_pct: 80.0,
    }];
    plan
}

/// Three statements and one request. The third statement has the hash of the request. The plans of the first and the
/// third ask for the same index.
fn requested(hash: &str, change: impl FnOnce(&mut [QueryStat])) -> FixtureScan {
    let mut fixture = healthy().table("orders", |_| {});
    for id in ["first", "second", "third"] {
        fixture = fixture.query(id, &format!("SELECT {id} FROM app.orders WHERE channel = @channel"), |query| {
            query.query_hash = (id == "third").then(|| "ABC".into());
            query.plan = (id != "second").then(|| asking_plan(None));
        });
    }
    let fixture = fixture.with(|fields| fields.missing_indexes.push(request(hash)));
    fixture.workload(|workload| change(&mut workload.queries)).admit()
}

/// The statements that ask for the only candidate, in the order they are named.
fn asking(fixture: &FixtureScan, plans: CheckPlans<'_>) -> Vec<String> {
    let queries = fixture.native_queries::<MssqlPlanFacts>();
    let admitted = || admitted_plans(fixture.base(), &queries, plans);
    let inputs = OptimizerInputs::bind(Box::new(OneIndex(fixture)), fixture.origin(), None, None, admitted).unwrap();
    assert_eq!(inputs.candidates.len(), 1);
    let linked = inputs.asking().asking(&inputs.candidates[0]);
    linked.into_iter().map(|query| query.id.clone()).collect()
}

fn channel_index(filter: &str) -> IndexStat {
    let fixture = healthy().table("orders", |_| {}).index("orders", "ix_channel", &["channel"], |_| {}).admit();
    IndexStat {
        filter: Some(filter.into()),
        filter_facts: None,
        missing_parts: None,
        ..fixture.base().fields().indexes[0].clone()
    }
}

fn serves(candidate: &Candidate, index: &IndexStat, linked: &[&QueryStat]) -> bool {
    FilteredIndex::for_request(candidate, std::iter::once(index), None, linked).is_some()
}

#[test]
fn filtered_advice_cannot_assemble_a_parameter_proof_from_different_statements() {
    let mut candidate = merge_candidates([&request("abc")]).pop().unwrap();
    candidate.equality.extend(["active".to_owned(), "expired".to_owned()]);
    let index = channel_index("[active] = 1 AND [expired] = 0");
    let fixture = requested("abc", |queries| {
        for (query, predicate) in queries.iter_mut().zip([
            "active = @active and expired = @expired",
            "active = @active",
            "expired = @expired",
        ]) {
            query.text = format!("select channel from app.orders where channel = @channel and {predicate}");
        }
    });
    let [complete, active, expired] = fixture.base().queries() else { panic!("three statements") };
    assert!(serves(&candidate, &index, &[complete]));
    assert!(!serves(&candidate, &index, &[]));
    for linked in [[active, expired], [complete, active], [expired, complete]] {
        assert!(
            !serves(&candidate, &index, &linked),
            "all named queries must pass the complete predicate as parameters"
        );
    }
}

#[test]
fn empty_or_detached_predicate_facts_cannot_authorize_filtered_advice() {
    let mut candidate = merge_candidates([&request("abc")]).pop().unwrap();
    let facts = |equalities| {
        Some(IndexFilterFacts {
            fingerprint: "filter:retained".into(),
            matching_queries: Vec::new(),
            equalities: Some(equalities),
        })
    };
    let mut index = channel_index("[active] = ?");
    index.filter_facts = facts(Vec::new());
    let fixture = requested("abc", |queries| {
        queries[0].text = "select channel from app.orders where channel = @channel and active = @active".into();
    });
    let query = &fixture.base().queries()[0];
    assert!(!serves(&candidate, &index, &[query]));
    candidate.equality.push("active".into());
    index.filter_facts = facts(vec![("active".into(), "?".into())]);
    assert!(serves(&candidate, &index, &[query]), "the redacted literal keeps the typed predicate");
    index.filter = None;
    assert!(!serves(&candidate, &index, &[query]), "an unfiltered definition cannot inherit an old predicate");
}

#[test]
fn repeated_optimizer_lookups_share_one_admission_and_preserve_original_statement_order() {
    let fixture = requested("abc", |queries| queries[1].query_hash = Some("abc".into()));
    let (rows, plans) = (fixture.base().queries(), fixture.plans());
    let native = fixture.native_queries::<MssqlPlanFacts>();
    let mut admissions = Vec::new();
    let workload = RequestWorkload::observe(&fixture.base().fields().server.database, rows, |position, _| {
        admissions.push(position);
        let plan = culprit_check_kit::statement_handle::check_query_plan_view(&native[position], Some(plans))?;
        Some(plan.wire().portable().index_hints.as_slice())
    });
    let candidate = merge_candidates(&fixture.base().fields().missing_indexes).pop().unwrap();
    for _ in 0..3 {
        let linked = workload.asking(&candidate);
        assert_eq!(linked.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(), ["second", "third", "first"]);
    }
    assert_eq!(admissions, [0, 1, 2]);
}

#[test]
fn a_reordered_statement_cannot_borrow_a_native_plan_hint_by_ordinal() {
    let fixture = requested("abc", |_| {});
    let mut reordered = fixture.native_queries::<MssqlPlanFacts>();
    assert!(admitted_plans(fixture.base(), &reordered, fixture.plans()).is_ok());
    reordered.swap(0, 1);
    assert!(admitted_plans(fixture.base(), &reordered, fixture.plans()).is_err());
}

#[test]
fn a_missing_hash_cannot_attribute_an_optimizer_request_to_an_unrelated_statement() {
    for hash in ["", "  ", REDACTED_PLACEHOLDER] {
        let fixture = requested(hash, |queries| {
            queries[2].query_hash = Some(hash.into());
            queries[2].plan = None;
        });
        assert_eq!(asking(&fixture, fixture.plans()), ["first"], "{hash:?} is no identity. The admitted plan is one");
    }
}

#[test]
fn a_foreign_plan_hint_cannot_link_a_local_optimizer_request() {
    let local = healthy().admit().base().fields().server.database.clone();
    for (database, expected) in [(local.as_str(), &["third", "first"][..]), ("other_database", &["third"])] {
        let fixture = requested("abc", |queries| queries[0].plan = Some(asking_plan(Some(database))));
        assert_eq!(asking(&fixture, fixture.plans()), expected, "{database}");
    }
}

#[test]
fn hashes_come_first_and_only_admitted_plan_hints_follow_once() {
    let fixture = requested("abc", |_| {});
    assert_eq!(asking(&fixture, fixture.plans()), ["third", "first"]);
    let other = Roster::new([&profile::PROFILE], &[]).unwrap();
    assert_eq!(
        asking(&fixture, CheckPlans::new(&other)),
        ["third"],
        "a plan of an engine that isn't there proves nothing"
    );
}

#[test]
fn a_request_without_one_current_table_is_no_candidate() {
    let candidates = |change: fn(&mut MissingIndex)| {
        let fixture = healthy().table("orders", |_| {}).with(|fields| {
            let mut asked = request("abc");
            change(&mut asked);
            fields.missing_indexes.push(asked);
        });
        let fixture = fixture.admit();
        let none = || Ok(Vec::new());
        let inputs = OptimizerInputs::bind(Box::new(OneIndex(&fixture)), fixture.origin(), None, None, none).unwrap();
        inputs.candidates.len()
    };
    assert_eq!(candidates(|_| {}), 1);
    assert_eq!(candidates(|asked| asked.schema = "missing".into()), 0);
}

/// The finding takes the cost of a new index from the catalog, over the time that the table's own counters have run. The
/// advice for the same request must not count the writes over another period, here the ten days of the workload.
#[test]
fn the_advice_takes_its_write_cost_from_the_catalog() {
    let two_days = counted_for(48.0, ScanFixture::TAKEN_AT, CounterStart::ServerStart);
    let fixture = healthy().table("orders", |table| {
        (table.rows, table.inserts, table.counted_from) = (Some(1e6), Some(240_000.0), two_days);
    });
    let fixture = fixture.with(|fields| fields.missing_indexes.push(request("abc"))).admit();
    let none = || Ok(Vec::new());
    let inputs = OptimizerInputs::bind(Box::new(OneIndex(&fixture)), fixture.origin(), None, None, none).unwrap();
    let server = ResolvedServer::open(&fixture.base().fields().server, fixture.engine()).unwrap();
    let advised = advisor::candidates(&inputs, server, fixture.policies(), None, &CatalogLinks::new([]));
    let [index] = advised.as_slice() else { panic!("one index is worth proposing") };
    assert_eq!(index.writes_per_day, Some(120_000.0));
}
