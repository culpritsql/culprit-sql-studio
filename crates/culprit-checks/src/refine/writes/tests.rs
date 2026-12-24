//! Write volume belongs to a table only when the statement names that very table.
use super::{super::test_support::*, Policy};
use crate::refine::{RefineContext, RefineHost, RefinePolicy::Writes as Rule, RefineSnapshot, RefinementInputs};
use culprit_model::{
    catalog::TableStat,
    finding::{
        CatalogObjectRef, Category, Finding, FindingBloat, FindingCause, FindingLargeRows, FindingLogWrite,
        FindingRole, QueryRef, SubjectKind,
    },
    workload::QueryCosts,
};

/// A finding of `check` about the statements `ids`.
fn about(check: &str, key: &str, ids: &[&str]) -> Finding {
    let mut f = finding(check, key, Category::Queries, subject(SubjectKind::Table, "shop.orders"));
    f.queries = ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    f
}

fn write_findings(s: &mut Snapshot, owner: &TableStat) -> (Finding, Finding) {
    let q = &mut s.workload.as_mut().unwrap().queries[0];
    q.rows = Some(100.0);
    q.costs = Some(QueryCosts { log_bytes: Some(10_000_000.0), ..Default::default() });
    let id = q.id.clone();
    let mut log = about("log-volume", &id, &[&id]);
    log.facts.refine_role = Some(culprit_model::finding::FindingRole::LogVolume);
    log.facts.explains_elapsed_time = Some(culprit_model::finding::ElapsedTimeExplanation::Direct);
    log.facts.log_write = Some(FindingLogWrite { bytes: 10_000_000.0, per_row: Some(100_000.0) });
    let mut large = about("large-rows", &owner.qualified(), &[]);
    large.subject.name = owner.qualified();
    large.facts.catalog_refs =
        vec![CatalogObjectRef::Table { schema: owner.schema.clone(), table: owner.name.clone() }];
    large.facts.cause = Some(FindingCause::LargeRows);
    large.facts.large_rows = Some(FindingLargeRows { rows: 100.0, size: 100_000_000.0, large: 80_000_000.0 });
    (large, log)
}

#[test]
fn log_volume_and_cold_update_evidence_never_cross_dotted_catalog_names() {
    let mut s = snapshot();
    let mut owner = s.tables[0].clone();
    owner.schema = "tenant.eu".into();
    owner.name = "orders".into();
    owner.updates = Some(200.0);
    owner.storage = Some(Default::default());
    owner.storage.as_mut().unwrap().hot_updates = Some(100.0);
    let mut other = owner.clone();
    other.schema = "tenant".into();
    other.name = "eu.orders".into();
    other.updates = Some(10_000.0);
    let (large, log) = write_findings(&mut s, &owner);
    let mut cold = about("hot-updates", &owner.qualified(), &[]);
    cold.subject.name = owner.qualified();
    cold.facts.catalog_refs = large.facts.catalog_refs.clone();
    cold.facts.cause = Some(FindingCause::HotUpdates);
    s.tables = vec![owner, other];
    s.columns.clear();
    for _ in 0..2 {
        for (policy, target) in [(Policy::LargeValues, &large), (Policy::ColdUpdates, &cold)] {
            let rule = Rule(policy);
            s.workload.as_mut().unwrap().queries[0].text = "UPDATE tenant.\"eu.orders\" SET payload = @p0".into();
            let mut unrelated = vec![target.clone(), log.clone()];
            assert!(refine(rule, &s, &mut unrelated).is_empty());
            assert_eq!(unrelated.len(), 2);

            s.workload.as_mut().unwrap().queries[0].text = "UPDATE \"tenant.eu\".orders SET payload = @p0".into();
            let mut matched = vec![target.clone(), log.clone()];
            assert_eq!(refine(rule, &s, &mut matched).len(), 1);
            assert_eq!(matched.len(), 1);
            assert_eq!(matched[0].queries[0].id, log.queries[0].id);

            let mut unproven = vec![target.clone(), log.clone()];
            unproven[0].facts.catalog_refs.clear();
            assert!(refine(rule, &s, &mut unproven).is_empty());
        }
        s.tables.reverse();
    }
}

#[test]
fn write_merges_keep_schemas_distinct_and_leave_ambiguous_names_alone() {
    let mut s = snapshot();
    let mut a = s.tables[0].clone();
    a.schema = "tenant_one".into();
    a.name = "orders".into();
    let mut b = a.clone();
    b.schema = "tenant_two".into();
    s.tables = vec![a, b];
    s.columns.clear();
    let owner = s.tables[0].clone();
    let (large, log) = write_findings(&mut s, &owner);
    for text in ["UPDATE tenant_two.orders SET payload = @p0", "UPDATE orders SET payload = @p0"] {
        s.workload.as_mut().unwrap().queries[0].text = text.into();
        let mut findings = vec![large.clone(), log.clone()];
        assert!(refine(Rule(Policy::LargeValues), &s, &mut findings).is_empty(), "{text}");
        assert_eq!(findings.len(), 2);
    }
    s.workload.as_mut().unwrap().queries[0].text = "UPDATE tenant_one.orders SET payload = @p0".into();
    let mut findings = vec![large, log];
    assert_eq!(refine(Rule(Policy::LargeValues), &s, &mut findings).len(), 1);
    assert_eq!(findings[0].queries.len(), 1);
    assert!(findings[0].summary.contains("The statement below writes them"));
}

/// Eight kilobytes of log a row is what a row's large values take. A smaller row can be logged for its other columns.
#[test]
fn log_volume_joins_large_rows_only_when_each_row_logs_a_page() {
    let mut s = snapshot();
    let owner = s.tables[0].clone();
    let (large, log) = write_findings(&mut s, &owner);
    s.workload.as_mut().unwrap().queries[0].text = "UPDATE shop.orders SET payload = @p0".into();
    let joined = |per_row: f64| {
        let mut log = log.clone();
        log.facts.log_write.as_mut().unwrap().per_row = Some(per_row);
        refine(Rule(Policy::LargeValues), &s, &mut vec![large.clone(), log]).len()
    };
    assert_eq!(joined(8_192.0), 1);
    assert_eq!(joined(8_191.0), 0);
}

/// Dead rows explain a table's bloat when they are at least the part of it that the engine says they can be.
#[test]
fn dead_rows_carry_the_bloat_they_can_explain() {
    let joined = |threshold: Option<f64>, dead: Option<f64>, bloated: f64| {
        let mut s = snapshot();
        (s.tables[0].rows, s.tables[0].dead_rows) = (Some(900.0), dead);
        let owned = |check: &str| {
            let mut found = about(check, "shop.orders", &[]);
            found.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() }];
            found
        };
        let mut bloat = owned("table-bloat");
        bloat.facts.refine_role = Some(FindingRole::TableBloat);
        bloat.facts.bloat = Some(FindingBloat { bytes: 1e9, share: bloated });
        let mut dead = owned("dead-rows");
        dead.facts.cause = Some(FindingCause::DeadRows);
        let other = owned("other");
        let mut findings = vec![other, bloat, dead];
        let fixture = admit(&s);
        let inputs = RefinementInputs::default();
        let host = RefineHost { dead_explains_bloat: threshold, ..RefineHost::portable() };
        let base = RefineSnapshot::from_base(fixture.base());
        let context = RefineContext::new(base, fixture.engine().spec(), None, &inputs, host);
        let trace = Rule(Policy::DeadRows).apply(&context, &mut findings);
        assert_eq!(trace.len(), 3 - findings.len());
        findings.iter().map(|finding| finding.check.to_string()).collect::<Vec<_>>() == ["other", "dead-rows"]
    };
    // A tenth of the table is dead.
    assert!(joined(Some(0.5), Some(100.0), 0.2));
    assert!(!joined(Some(0.5), Some(100.0), 0.21));
    assert!(!joined(Some(0.5), None, 0.2));
    assert!(!joined(None, Some(100.0), 0.2), "the engine doesn't say");
}

#[test]
fn an_update_explains_cold_rows_when_it_changed_half_of_them() {
    let mut s = snapshot();
    let table = &mut s.tables[0];
    table.updates = Some(200.0);
    table.storage = Some(Default::default());
    let owner = table.clone();
    let (large, log) = write_findings(&mut s, &owner);
    let mut cold = about("hot-updates", "shop.orders", &[]);
    cold.facts.catalog_refs = large.facts.catalog_refs;
    cold.facts.cause = Some(FindingCause::HotUpdates);
    let mut joined = |text: &str, hot: Option<f64>, rows: Option<f64>| {
        s.tables[0].storage.as_mut().unwrap().hot_updates = hot;
        let query = &mut s.workload.as_mut().unwrap().queries[0];
        (query.text, query.rows) = (text.into(), rows);
        refine(Rule(Policy::ColdUpdates), &s, &mut vec![cold.clone(), log.clone()]).len() == 1
    };
    const UPDATE: &str = "UPDATE shop.orders SET payload = @p0";
    assert!(joined(UPDATE, Some(100.0), Some(50.0)));
    assert!(!joined(UPDATE, Some(100.0), Some(49.0)));
    assert!(!joined(UPDATE, Some(100.0), None));
    assert!(!joined(UPDATE, None, Some(50.0)), "how many were hot wasn't read");
    assert!(!joined(UPDATE, Some(200.0), Some(50.0)), "every update was hot");
    assert!(!joined("INSERT INTO shop.orders (payload) VALUES (@p0)", Some(100.0), Some(50.0)));
}

/// Each writer says what it logged, and the sentence adds them up by kind.
#[test]
fn large_rows_say_what_each_of_their_writers_logged() {
    let told = |texts: [&str; 2], rows: [Option<f64>; 2], second: f64| {
        let mut s = snapshot();
        let owner = s.tables[0].clone();
        let (mut large, log) = write_findings(&mut s, &owner);
        let workload = s.workload.as_mut().unwrap();
        for ((query, text), rows) in workload.queries.iter_mut().zip(texts).zip(rows) {
            (query.text, query.rows) = (text.into(), rows);
        }
        workload.queries[1].costs = Some(QueryCosts { log_bytes: Some(second), ..Default::default() });
        large.queries = vec![QueryRef { id: workload.queries[1].id.clone(), plan_node: None, note: None }];
        let mut findings = vec![large, log];
        assert_eq!(refine(Rule(Policy::LargeValues), &s, &mut findings).len(), 1);
        let found = findings.remove(0);
        let mut notes: Vec<_> = found.queries.into_iter().map(|query| (query.id, query.note)).collect();
        notes.sort();
        let total = found.metrics.iter().find(|metric| metric.is("refine.writes.metric.log_written_by_its_writes"));
        (found.summary, notes.into_iter().map(|(_, note)| note).collect::<Vec<_>>(), total.unwrap().value)
    };
    const UPDATE: &str = "UPDATE shop.orders SET payload = @p0";
    const INSERT: &str = "INSERT INTO shop.orders (payload) VALUES (@p0)";
    let hundred = Some(100.0);
    // Listed by identity: the statement by day, then the one by state.
    let (summary, notes, total) = told([UPDATE, UPDATE], [hundred, hundred], 20_000_000.0);
    assert!(summary.contains("The 2 updates below logged") && summary.contains("a row"), "{summary}");
    assert!(notes.iter().all(|note| note.as_deref().is_some_and(|note| note.starts_with("Writes about"))), "{notes:?}");
    assert_eq!(total, 30_000_000.0);
    let (summary, _, _) = told([UPDATE, INSERT], [hundred, hundred], 20_000_000.0);
    assert!(summary.contains("The 2 statements below"), "{summary}");
    assert!(summary.contains("by an insert") && summary.contains("by an update"), "{summary}");
    // One of them didn't count its rows, so neither its note nor the sum says how much a row takes.
    let (summary, notes, _) = told([UPDATE, UPDATE], [hundred, None], 20_000_000.0);
    assert!(summary.contains("The 2 updates below logged") && !summary.contains("a row"), "{summary}");
    assert!(notes[0].as_deref().unwrap().starts_with("Wrote"), "{notes:?}");
    // A statement that logged nothing, or that counted no rows, wrote none of them.
    let (_, notes, total) = told([UPDATE, UPDATE], [Some(0.0), hundred], 0.0);
    assert_eq!((notes[0].as_deref(), total), (None, 10_000_000.0));
    assert!(notes[1].as_deref().unwrap().starts_with("Wrote"), "{notes:?}");
}
