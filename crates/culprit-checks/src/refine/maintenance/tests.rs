use culprit_model::{
    Metric, Severity, Unit,
    finding::{Category, Finding},
};

use super::{
    super::{
        RefinePolicy::Maintenance as Rule,
        test_support::{finding, refine, snapshot, subject, with_context},
    },
    *,
};

fn about(check: &str, kind: SubjectKind, name: &str) -> Finding {
    finding(check, name, Category::Maintenance, subject(kind, name))
}

fn caused(cause: FindingCause, check: &str, table: &str) -> Finding {
    let mut found = about(check, SubjectKind::Table, table);
    found.facts.cause = Some(cause);
    found.severity = Severity::High;
    found
}

fn owned_by(mut finding: Finding, references: &[(&str, &str)]) -> Finding {
    finding.facts.catalog_refs = references
        .iter()
        .map(|(schema, table)| CatalogObjectRef::Table { schema: (*schema).into(), table: (*table).into() })
        .collect();
    finding
}

fn counted(key: &str, value: f64) -> Metric {
    Metric::new(key, value, Unit::Count).keyed(key)
}

fn checks(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|finding| finding.check.as_str()).collect()
}

#[test]
fn the_plan_cache_carries_the_compiles_it_causes() {
    let mut compiles = about("compiles", SubjectKind::Setting, "compiles");
    compiles.facts.refine_role = Some(FindingRole::CompilePressure);
    compiles.severity = Severity::High;
    compiles.metrics = vec![counted(COMPILES[0], 9.0), counted("common.metric.executions", 5.0)];
    let mut cache = about("plan-cache", SubjectKind::Setting, "cache");
    cache.facts.cause = Some(FindingCause::PlanCache);
    let other = about("other", SubjectKind::Setting, "other");
    let mut findings = vec![other.clone(), compiles.clone(), cache.clone()];
    let trace = refine(Rule(Policy::Compiles), &snapshot(), &mut findings);
    assert_eq!((checks(&findings), trace.len()), (vec!["other", "plan-cache"], 1));
    assert_eq!((findings[1].severity, findings[1].metrics.len()), (Severity::High, 1));
    for alone in [vec![other.clone(), compiles], vec![other, cache]] {
        let mut findings = alone.clone();
        assert!(refine(Rule(Policy::Compiles), &snapshot(), &mut findings).is_empty());
        assert_eq!(checks(&findings), checks(&alone));
    }
}

#[test]
fn dead_rows_carry_the_statistics_of_the_same_table() {
    let joined = |stale: Finding, dead: Finding| {
        let mut findings = vec![stale, dead];
        let trace = refine(Rule(Policy::Statistics), &snapshot(), &mut findings);
        assert_eq!(trace.len(), 2 - findings.len());
        findings.len() == 1
    };
    let stale = |table| caused(FindingCause::TableStatistics, "stale-stats", table);
    let dead = |table| caused(FindingCause::DeadRows, "dead-rows", table);
    assert!(joined(stale("shop.orders"), dead("shop.orders")));
    assert!(!joined(stale("shop.orders"), dead("shop.items")));
    assert!(!joined(stale("shop.gone"), dead("shop.gone")), "neither names a table of the scan");
    assert!(!joined(about("stale-stats", SubjectKind::Table, "shop.orders"), dead("shop.orders")));
    assert!(!joined(stale("shop.orders"), about("dead-rows", SubjectKind::Table, "shop.orders")));
    let mut setting = stale("shop.orders");
    setting.subject.kind = SubjectKind::Setting;
    assert!(!joined(setting, dead("shop.orders")));

    // What a finding refers to decides which table its name means.
    let dotted = [("shop.eu", "orders"), ("shop", "eu.orders")];
    let own = |finding: Finding, references: &[(&str, &str)]| owned_by(finding, references);
    let (stale, dead) = (stale("shop.eu.orders"), dead("shop.eu.orders"));
    assert!(joined(own(stale.clone(), &dotted[..1]), own(dead.clone(), &dotted[..1])));
    assert!(!joined(own(stale.clone(), &dotted[..1]), own(dead.clone(), &dotted[1..])));
    assert!(!joined(own(stale.clone(), &dotted), own(dead.clone(), &dotted)), "the name fits both");
    let twice = [dotted[0], dotted[0], ("shop", "items")];
    assert!(joined(own(stale, &twice), own(dead, &dotted[..1])));
}

#[test]
fn stale_statistics_say_how_many_changes_they_miss() {
    let summary = |metric: Option<Metric>| {
        let mut stale = caused(FindingCause::TableStatistics, "stale-stats", "shop.orders");
        stale.metrics.extend(metric);
        let mut findings = vec![stale, caused(FindingCause::DeadRows, "dead-rows", "shop.orders")];
        let trace = refine(Rule(Policy::Statistics), &snapshot(), &mut findings);
        assert_eq!(trace[0].tables, ["shop.orders"]);
        findings.remove(0).summary
    };
    let changed = summary(Some(counted(CHANGES_SINCE_UPDATE, 900.0)));
    assert!(changed.contains("(900 changes since the last analyze)"), "{changed}");
    let unread = summary(Some(counted("common.metric.executions", 900.0)));
    assert!(unread.starts_with("Its statistics are behind too: "), "{unread}");
}

#[test]
fn a_slot_carries_the_cleanup_only_its_own_proof_ties_to_it() {
    let proof = |key: &str, horizon, name: &str| RetentionSlotProof {
        key: key.into(),
        horizon,
        name: name.into(),
        transactions: 700,
    };
    let held = |key: Option<&str>, horizon: Option<CleanupHorizon>| {
        let mut held = about("held-cleanup", SubjectKind::Database, "orders");
        held.facts.refine_role = Some(FindingRole::HeldCleanup);
        held.facts.cleanup_retention_key = key.map(Into::into);
        held.facts.cleanup_horizon = horizon;
        held
    };
    use CleanupHorizon::{Catalog, Data};
    let proofs = [proof("one", Catalog, "first"), proof("one", Data, "second"), proof("two", Data, "third")];
    let hold = |finding: Finding| {
        let holds = slot_holds(&proofs, &[about("other", SubjectKind::Database, "orders"), finding]);
        holds.into_iter().next().map(|hold| (hold.from, hold.name, hold.transactions, hold.catalog_only))
    };
    assert_eq!(hold(held(Some("one"), Some(Data))), Some((1, "second".into(), 700.0, false)));
    assert_eq!(hold(held(Some("one"), Some(Catalog))), Some((1, "first".into(), 700.0, true)));
    assert_eq!(hold(held(Some("two"), Some(Catalog))), None);
    assert_eq!(hold(held(None, Some(Data))), None);
    assert_eq!(hold(held(Some("one"), None)), None);
    let mut other = held(Some("one"), Some(Data));
    other.facts.refine_role = Some(FindingRole::ReplicaLag);
    assert_eq!(hold(other), None);
    assert!(slot_holds(&[], &[held(Some("one"), Some(Data))]).is_empty());

    let slot = |name: &str, role| {
        let mut slot = about("replica-lag", SubjectKind::Database, name);
        slot.facts.refine_role = Some(role);
        slot
    };
    let into = |findings: Vec<Finding>| {
        let holds = slot_holds(&proofs, &findings);
        with_context(&snapshot(), |cx| {
            let dialect = cx.profile.dialect();
            decide(Policy::Slot, cx.snapshot.tables, &holds, &findings, dialect).pop().map(|decision| decision.into)
        })
    };
    use FindingRole::{ReplicaLag, TableBloat};
    let held = held(Some("one"), Some(Data));
    let (another, not_a_slot) = (slot("third", ReplicaLag), slot("second", TableBloat));
    assert_eq!(into(vec![held.clone(), another.clone(), not_a_slot.clone(), slot("second", ReplicaLag)]), Some(3));
    assert_eq!(into(vec![held, another, not_a_slot]), None);
}
