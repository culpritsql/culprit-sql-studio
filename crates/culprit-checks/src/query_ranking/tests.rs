use super::*;
use culprit_check_kit::recorded_statement::{
    CallLevel, FoundQueries, RecordedName, RecordedPlan, SeenRunning, StatementHash, StatementIdentity, TextKey,
};
use culprit_model::{
    NativePlanIdentity, NativeQueryIdentity, NativeValue, TelemetryInterval, WaitClass,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{RecordedPeriod, RecordedQuery},
    },
};
use std::collections::BTreeMap;

/// Every query that has a hash is a statement of its own.
pub(crate) struct OneQueryPerStatement;

impl RecordedStatements for OneQueryPerStatement {
    fn identify<'q>(&self, query: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        Some(StatementIdentity {
            hash: StatementHash::OfTables(match query.query.qualifiers.get(HASH) {
                Some(hash) => hash,
                None => query.context.get("fingerprint")?.shown()?,
            }),
            text_key: TextKey::NotKept,
            text: query.text,
            told_apart_by: BTreeMap::new(),
            object: None,
            object_lookup: None,
            level: if query.context.contains_key("called") { CallLevel::Nested } else { CallLevel::TopLevel },
        })
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, _: &SeenRunning<'_>, _: &[RecordedName<'_>], _: bool) -> FoundQueries {
        FoundQueries::Unknown
    }

    fn plan_of<'p>(&self, _: &SeenRunning<'_>, _: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

/// Known without the definition of the query.
const HASH: &str = "hash";

pub(crate) fn known_by_its_hash(hash: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: hash.into(), qualifiers: [(HASH.into(), hash.into())].into() }
}

struct Query {
    query: NativeQueryIdentity,
    context: BTreeMap<String, NativeValue>,
    text: Option<&'static str>,
    work: RecordedWork,
}

fn query(id: &str, work: RecordedWork) -> Query {
    Query {
        query: NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() },
        context: [("fingerprint".into(), id.into())].into(),
        text: Some("SELECT 1"),
        work,
    }
}

fn work(calls: f64, elapsed_ms: f64) -> RecordedWork {
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), longest_ms: None, cpu_ms: None, ..RecordedWork::nothing() }
}

fn waited(class: WaitClass, ms: f64, work: RecordedWork) -> RecordedWork {
    let waits = RecordedWaits { known_ms: [(class, ms)].into(), unassigned_ms: 0.0 };
    RecordedWork { totals: RecordedTotals { waits: Some(waits), ..work.totals }, ..work }
}

fn ranked(queries: &[Query]) -> RankedStatements {
    ranked_with(queries, vec![], None)
}

fn ranked_with(queries: &[Query], unnamed: Vec<RecordedWork>, unlisted: Option<OmittedStatements>) -> RankedStatements {
    let unnamed = unnamed.into_iter().map(|work| UndescribedQuery { query: None, work, is_nested: false });
    let RecognizedStatements { ranked, without_text, .. } = recorded_with(queries, unnamed.collect(), unlisted);
    let without_text = without_text.unwrap();
    assert!(without_text.statements.is_empty() && without_text.others == ranked.omitted);
    ranked
}

fn recorded_with(
    queries: &[Query],
    undescribed: Vec<UndescribedQuery<'_>>,
    unlisted: Option<OmittedStatements>,
) -> RecognizedStatements {
    let mut whole = RecordedWork::nothing();
    let rest = unlisted.iter().map(|rest| &rest.work);
    let own = queries.iter().filter(|query| !query.context.contains_key("called")).map(|query| &query.work);
    let undescribed_work = undescribed.iter().filter(|query| !query.is_nested).map(|query| &query.work);
    own.chain(undescribed_work).chain(rest).for_each(|work| whole.add(work));
    let interval = TelemetryInterval {
        native_id: "71".into(),
        from: "2030-05-06T04:00:00Z".into(),
        until: "2030-05-06T05:00:00Z".into(),
    };
    let queries: Vec<_> = queries
        .iter()
        .map(|query| RecordedQuery {
            query: &query.query,
            context: &query.context,
            text: query.text,
            plans: vec![],
            work: query.work.clone(),
        })
        .collect();
    let whole = RecordedPeriod::one(interval, whole);
    let recorded = RecordedInterval { whole, queries, undescribed, unlisted };
    let recognized = rank_statements(&OneQueryPerStatement, recorded);
    assert!(recognized.ranked.is_valid());
    recognized
}

fn ids(ranked: &RankedStatements) -> Vec<&str> {
    ranked.statements.iter().map(|statement| statement.members[0].query.query_id.as_str()).collect()
}

/// Statements that need more time than the ones a test is about: "busy 1" needs the most.
fn busy(count: usize) -> Vec<Query> {
    (1..=count).map(|n| query(&format!("busy {n}"), work(1.0, 1_000_000.0 - n as f64))).collect()
}

#[test]
fn the_statement_with_most_lock_waits_is_ranked_even_if_it_needs_little_time() {
    let update = waited(WaitClass::Lock, 4849.0, work(1014.0, 6000.0));
    let mut queries = busy(20);
    queries.push(query("update", update));
    queries.push(query("other", waited(WaitClass::Lock, 106.0, work(1.0, 200.0))));
    let ranked = ranked(&queries);
    assert_eq!(ids(&ranked), ["busy 1", "busy 2", "busy 3", "busy 4", "busy 5", "update", "other"]);
    let locks = WorkMeasure::Wait { class: WaitClass::Lock };
    let share = ranked.share(&ranked.statements[5], locks).unwrap();
    assert_eq!((share.own, share.whole, share.calls), (4849.0, 4955.0, Some(1014.0)));
    assert!(ranked.share(&ranked.statements[5], WorkMeasure::Elapsed).unwrap().ratio() < 0.001);
    let omitted = ranked.omitted.as_ref().unwrap();
    assert_eq!((omitted.statements, omitted.work.calls), (15, 15.0));
}

#[test]
fn the_statement_that_fails_most_is_ranked_even_if_it_does_nothing_else() {
    let failed = |times| RecordedWork { failed_calls: Some(times), ..work(1.0, 1.0) };
    let mut queries = busy(20);
    queries.extend([query("fails", failed(1.0)), query("never fails", failed(0.0))]);
    assert_eq!(ids(&ranked(&queries)), ["busy 1", "busy 2", "busy 3", "busy 4", "busy 5", "fails"]);
}

#[test]
fn every_kind_of_work_brings_its_largest_statements() {
    let base = || work(1.0, 1.0);
    let cpu = RecordedWork { cpu_ms: Some(5.0), ..base() };
    let with = |totals| RecordedWork { totals, ..base() };
    let none = || RecordedTotals {
        rows: None,
        logical_reads: None,
        physical_reads: None,
        log_bytes: None,
        temporary_bytes: None,
        planning_ms: None,
        io_ms: None,
        waits: None,
    };
    let mut queries = busy(5);
    queries.extend([
        query("cpu", cpu),
        query("rows", with(RecordedTotals { rows: Some(5.0), ..none() })),
        query("logical", with(RecordedTotals { logical_reads: Some(5.0), ..none() })),
        query("physical", with(RecordedTotals { physical_reads: Some(5.0), ..none() })),
        query("log", with(RecordedTotals { log_bytes: Some(5.0), ..none() })),
        query("temporary", with(RecordedTotals { temporary_bytes: Some(5.0), ..none() })),
        query("planning", with(RecordedTotals { planning_ms: Some(5.0), ..none() })),
        query("io", with(RecordedTotals { io_ms: Some(5.0), ..none() })),
        query("calls", work(9.0, 1.0)),
        query("irregular", RecordedWork { longest_ms: Some(0.9), ..work(2.0, 1.0) }),
        query("one slow run", RecordedWork { longest_ms: Some(1.0), ..base() }),
    ]);
    // One run says nothing about regularity, and a statement needs another reason to be listed.
    let expected = [
        ["busy 1", "busy 2", "busy 3", "busy 4", "busy 5"],
        ["cpu", "rows", "logical", "physical", "calls"],
        ["log", "temporary", "planning", "io", "irregular"],
    ];
    let ranked = ranked(&queries);
    let mut listed = ids(&ranked);
    listed.sort_unstable();
    let mut expected = expected.concat();
    expected.sort_unstable();
    assert_eq!(listed, expected);
    assert_eq!(ranked.omitted.as_ref().map(|rest| rest.statements), Some(1));
}

#[test]
fn a_full_list_keeps_the_first_statement_of_every_kind_of_work() {
    let queries: Vec<_> = WaitClass::ALL
        .iter()
        .flat_map(|class| (1..=5).map(move |n| (*class, n)))
        .map(|(class, n)| query(&format!("{class:?} {n}"), waited(class, 10.0 - f64::from(n), work(1.0, 0.0))))
        .collect();
    let ranked = ranked(&queries);
    let listed = ids(&ranked);
    assert_eq!(listed.len(), MAX_RANKED_STATEMENTS);
    assert!(WaitClass::ALL.iter().all(|class| listed.contains(&format!("{class:?} 1").as_str())));
    assert_eq!(ranked.omitted.as_ref().unwrap().statements as usize, queries.len() - MAX_RANKED_STATEMENTS);
}

#[test]
fn queries_that_only_share_a_hash_do_not_take_the_place_of_a_proven_statement() {
    let unproven = |id, elapsed_ms| Query { text: None, ..query(id, work(1.0, elapsed_ms)) };
    let proven = |id| query(id, work(1.0, 50.0));
    let queries: Vec<_> =
        ["a", "b"].map(|id| unproven(id, 50.0)).into_iter().chain(["c", "d", "e", "f", "g"].map(proven)).collect();
    assert_eq!(ids(&ranked(&queries)), ["c", "d", "e", "f", "g"]);
    // With more time it's ranked like any other. All ran once, so the proven ones still bring five by their calls.
    let first = [unproven("a", 51.0)].into_iter().chain(["c", "d", "e", "f", "g"].map(proven)).collect::<Vec<_>>();
    assert_eq!(ids(&ranked(&first)), ["a", "c", "d", "e", "f", "g"]);
    // Whose work the others did isn't known, and it can be the work of a listed one.
    let left_out = |queries: &[Query]| ranked(queries).omitted.map(|rest| (rest.statements, rest.unidentified));
    assert_eq!(left_out(&queries), Some((2, work(2.0, 100.0))));
    let known = ["a", "b"].map(|id| query(id, work(1.0, 49.0))).into_iter().chain(queries.into_iter().skip(2));
    assert_eq!(left_out(&known.collect::<Vec<_>>()), Some((2, RecordedWork::nothing())));
}

#[test]
fn a_query_that_nobody_can_identify_still_counts_as_left_out() {
    let mut unknown = query("2", RecordedWork { extent: WorkExtent::AtLeast, ..work(3.0, 30.0) });
    unknown.context.clear();
    let ranked = ranked(&[query("1", work(1.0, 10.0)), unknown]);
    assert_eq!(ids(&ranked), ["1"]);
    let expected = RecordedWork { extent: WorkExtent::AtLeast, ..work(3.0, 30.0) };
    assert_eq!(ranked.omitted, Some(nameless(1, expected.clone(), expected)));
}

/// The sum of statements that nobody can identify, and what one of them did at most.
fn nameless(statements: u32, work: RecordedWork, highest: RecordedWork) -> OmittedStatements {
    OmittedStatements { statements, unidentified: work.clone(), work, highest, ..OmittedStatements::nothing() }
}

#[test]
fn a_left_out_statement_with_the_hash_of_a_listed_one_is_named() {
    let same = |id, text, elapsed_ms| Query {
        text,
        context: [("fingerprint".into(), "same".into())].into(),
        ..query(id, work(1.0, elapsed_ms))
    };
    let small = [("a", None), ("b", Some("SELECT 2")), ("c", Some("SELECT 3"))];
    let small = small.map(|(id, text)| same(id, text, 1.0));
    let mut queries: Vec<_> = busy(20).into_iter().chain(small).collect();
    let named = |queries: &[Query]| ranked(queries).omitted.unwrap().same_hash;
    assert_eq!(named(&queries), [], "none of them is like a listed one");
    queries[0] = same("busy 1", Some("SELECT 1"), 1_000_000.0);
    let named = named(&queries);
    assert_eq!(named.len(), SAME_HASH, "more of them don't say more");
    assert!(named.iter().all(|id| shares_hash(id, &ranked(&queries).statements[0].id)));
}

#[test]
fn work_that_the_source_did_not_describe_counts_as_left_out() {
    let ranked = ranked_with(&[query("1", work(1.0, 10.0))], vec![work(3.0, 30.0), work(4.0, 40.0)], None);
    assert_eq!(ids(&ranked), ["1"]);
    assert_eq!(ranked.omitted, Some(nameless(2, work(7.0, 70.0), work(4.0, 40.0))));
}

#[test]
fn work_without_a_text_can_only_be_of_a_statement_with_the_same_hash() {
    let [same, other] = ["1", "2"].map(known_by_its_hash);
    let without_text = |query, work, is_nested| UndescribedQuery { query: Some(query), work, is_nested };
    let read = || {
        vec![
            without_text(&same, work(3.0, 30.0), false),
            without_text(&other, work(4.0, 600.0), false),
            without_text(&other, work(5.0, 50.0), true),
        ]
    };
    let RecognizedStatements { ranked, without_text, .. } = recorded_with(&[query("1", work(1.0, 10.0))], read(), None);
    assert_eq!(ids(&ranked), ["1"], "a report doesn't list what may not be the application's");
    let rest = ranked.omitted.unwrap();
    assert_eq!((rest.statements, &rest.work, &rest.nested), (2, &work(7.0, 630.0), &work(5.0, 50.0)));
    assert_eq!((&rest.unidentified, &rest.unidentified_nested), (&work(3.0, 30.0), &RecordedWork::nothing()));
    assert_eq!((rest.highest.calls, rest.highest.elapsed_ms), (9.0, Some(650.0)));
    let page = without_text.unwrap();
    let id = StatementId::HashOnly { hash: "2".into(), schema: None };
    assert_eq!(page.statements, [(id, work(9.0, 650.0))]);
    let others = page.others.unwrap();
    assert_eq!((others.statements, others.work, others.nested), (1, work(3.0, 30.0), RecordedWork::nothing()));

    // Another hour of the same window can have its text, and then this is the work of a listed statement.
    let whole = RecordedPeriod::one(ranked.whole[0].interval.clone(), work(7.0, 630.0));
    let window = RecordedInterval { whole, queries: vec![], undescribed: read(), unlisted: None };
    let RecognizedStatements { ranked, without_text, .. } = recognize_statements(&OneQueryPerStatement, window);
    let rest = ranked.omitted.unwrap();
    assert_eq!((&rest.unidentified, &rest.unidentified_nested), (&work(7.0, 630.0), &work(5.0, 50.0)));
    assert_eq!(without_text, None);
}

#[test]
fn a_page_names_only_the_main_statements_without_a_text() {
    let names: Vec<_> = (0..20).map(|n| known_by_its_hash(&format!("hash {n}"))).collect();
    let read = |time: fn(usize) -> f64| {
        let queries = names.iter().enumerate();
        queries.map(move |(n, name)| UndescribedQuery { query: Some(name), work: work(1.0, time(n)), is_nested: false })
    };
    let named = |time| {
        let recognized = recorded_with(&busy(20), read(time).collect(), None);
        assert_eq!(ids(&recognized.ranked), ["busy 1", "busy 2", "busy 3", "busy 4", "busy 5"]);
        let rest = recognized.ranked.omitted.unwrap();
        assert_eq!((rest.statements, rest.unidentified), (35, RecordedWork::nothing()));
        recognized.without_text.unwrap().statements.len()
    };
    assert_eq!(named(|_| 1.0), 0, "each of the others has more work");
    assert_eq!(named(|n| if n == 0 { 2_000_000.0 } else { 1.0 }), 1);
    assert_eq!(named(|n| 2_000_000.0 + n as f64), PER_MEASURE);
}

#[test]
fn a_sum_of_many_statements_counts_all_of_them_as_left_out() {
    let at_least = |calls, elapsed_ms| RecordedWork { extent: WorkExtent::AtLeast, ..work(calls, elapsed_ms) };
    let many = at_least(50.0, 500.0);
    let sum = Some(nameless(40, many.clone(), many.clone()));
    let ranked = ranked_with(&[query("1", work(1.0, 10.0))], vec![work(3.0, 30.0)], sum);
    assert_eq!(ranked.omitted, Some(nameless(41, at_least(53.0, 530.0), many)), "one of them can have done it all");
}

#[test]
fn a_statement_that_others_called_does_not_count_twice_when_it_is_left_out() {
    // Others have more of each kind of work.
    let mut called = query("inner", work(1.0, 1.0));
    called.context.insert("called".into(), "".into());
    let mut queries: Vec<_> = busy(5).into_iter().map(|query| Query { work: work(2.0, 1000.0), ..query }).collect();
    queries.push(called);
    let left_out = |ranked: RankedStatements| {
        assert_eq!(ranked.statements.len(), 5);
        let rest = ranked.omitted.unwrap();
        let mut sum = rest.work.clone();
        ranked.statements.iter().for_each(|statement| sum.add(&statement.work()));
        let whole = &ranked.whole[0].work;
        assert!(sum.calls <= whole.calls && sum.elapsed_ms <= whole.elapsed_ms, "{sum:?} of {whole:?}");
        assert_eq!(rest.unidentified_nested, RecordedWork::nothing(), "its text is known");
        (rest.statements, rest.work, rest.nested)
    };
    assert_eq!(left_out(ranked(&queries)), (1, RecordedWork::nothing(), work(1.0, 1.0)));

    // It also ran once by itself, so something is missing from the sum.
    let mut alone = query("inner", work(1.0, 2.0));
    alone.query.query_id = "inner alone".into();
    queries.push(alone);
    let at_least = RecordedWork { extent: WorkExtent::AtLeast, ..RecordedWork::nothing() };
    assert_eq!(left_out(ranked(&queries)), (1, at_least, work(2.0, 3.0)));
}

#[test]
fn a_statement_that_did_nothing_or_has_no_known_time_comes_last_or_not_at_all() {
    let unknown_time = RecordedWork { elapsed_ms: None, ..work(2.0, 0.0) };
    let ranked = ranked(&[query("1", unknown_time), query("2", work(1.0, 5.0)), query("3", work(0.0, 0.0))]);
    assert_eq!(ids(&ranked), ["2", "1"]);
}

/// Two schemas can have a statement each with one hash, and a row without a schema can be of both.
#[test]
fn a_hash_without_its_schema_can_be_the_one_of_several_statements() {
    let id = |schema: Option<&str>| StatementId::HashOnly { hash: "1".into(), schema: schema.map(Into::into) };
    let query = known_by_its_hash("1");
    let found = |schemas: &[Option<&str>]| {
        let queries = schemas.iter().map(|schema| {
            let query = UndescribedQuery { query: Some(&query), work: work(1.0, 1.0), is_nested: false };
            (Some(id(*schema)), query)
        });
        let (found, unknown) = known_by_hash(&[], queries.collect());
        (found.into_iter().map(|one| (one.id, one.own.calls)).collect::<Vec<_>>(), unknown.len())
    };
    let [shop, archive] = [Some("shop"), Some("archive")];
    assert_eq!(found(&[shop, shop, archive]), (vec![(id(archive), 1.0), (id(shop), 2.0)], 0));
    assert_eq!(found(&[shop, None, None]), (vec![], 3));
}
