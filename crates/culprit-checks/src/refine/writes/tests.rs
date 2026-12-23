//! Write volume belongs to a table only when the statement names that very table.
use super::{super::test_support::*, Policy};
use crate::refine::RefinePolicy::Writes as Rule;
use culprit_model::{
    catalog::TableStat,
    finding::{
        CatalogObjectRef, Category, Finding, FindingCause, FindingLargeRows, FindingLogWrite, QueryRef, SubjectKind,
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
