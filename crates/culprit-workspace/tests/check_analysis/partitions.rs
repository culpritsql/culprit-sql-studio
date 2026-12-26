//! PostgreSQL partitions and operator classes: what the index checks judge at the parent, and which indexes on the same
//! column serve different queries.

use culprit_core::{IndexStat, SnapshotDraft as Snapshot, TableStat};
use culprit_model::catalog::ForeignKey;

fn snapshot() -> Snapshot {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/postgres-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut s: Snapshot = serde_json::from_str(&text).expect("snapshot");
    // A week and more of usage counters, so "never read" can be said at all.
    s.server.started_at = Some("2026-09-01T00:00:00Z".into());
    if let Some(p) = s.pressure.as_mut() {
        p.uptime_hours = Some(24.0 * 40.0);
    }
    s
}

fn index(s: &Snapshot, table: &str, name: &str, columns: &[&str]) -> IndexStat {
    let mut i = s.indexes.iter().find(|i| i.table == "orders").expect("an index to copy").clone();
    i.table = table.into();
    i.name = name.into();
    i.columns = columns.iter().map(|c| c.to_string()).collect();
    i.include.clear();
    i.filter = None;
    i.is_primary_key = false;
    i.is_unique = false;
    i.is_clustered = false;
    i.is_disabled = false;
    i.reads = Some(0.0);
    i.size_bytes = Some(8.0 * 1024.0 * 1024.0);
    i.partition_of = None;
    i.opclasses = None;
    i.created_at_latest = None;
    i
}

fn partition(s: &Snapshot, name: &str) -> TableStat {
    let mut t = s.tables.iter().find(|t| t.name == "orders").expect("orders").clone();
    t.name = name.into();
    t.partition_of = Some("public.events".into());
    t
}

fn ids(s: Snapshot) -> Vec<String> {
    {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .findings
    .into_iter()
    .map(|f| f.id.to_string())
    .collect()
}

#[test]
fn unused_hypertable_index_advice_describes_the_generated_locking_behavior() {
    let mut s = snapshot();
    s.pressure.get_or_insert_with(Default::default).uptime_hours = Some(24.0 * 40.0);
    s.tables.iter_mut().find(|t| t.name == "orders").unwrap().kind = Some("hypertable".into());
    let i = index(&s, "orders", "events_unused", &["total"]);
    s.indexes.push(i);
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.id == "unused-index:public.orders").unwrap();
    let fix = f.fix.as_ref().unwrap();
    assert!(
        !super::granted_suggested(&report.snapshot.server.engine, fix.sql.as_ref()).unwrap().contains("CONCURRENTLY")
    );
    assert!(fix.summary.starts_with("TimescaleDB can't drop an index of a hypertable concurrently"), "{}", fix.summary);
    assert!(fix.summary.contains("maintenance window"));
    assert!(!fix.summary.contains("writes aren't blocked"));
}

/// The server refuses `DROP INDEX CONCURRENTLY` there, and any other drop stops everybody. The advice begins with that.
#[test]
fn a_duplicate_on_a_partitioned_table_says_first_who_waits_for_its_drop() {
    let mut s = snapshot();
    let mut events = partition(&s, "events");
    (events.partition_of, events.kind) = (None, Some("partitioned".into()));
    let month = partition(&s, "events_2026_08");
    s.tables.extend([events, month]);
    for name in ["events_tenant_idx", "events_tenant_idx1"] {
        let mut index = index(&s, "events", name, &["tenant_id"]);
        index.reads = Some(500.0);
        s.indexes.push(index);
    }
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
    let owner = roster.require(&s.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(s, &[], &roster, owner).unwrap();
    let found = report.findings.iter().find(|f| f.id.starts_with("duplicate-index:public.events.")).unwrap();
    let fix = found.fix.as_ref().unwrap();
    assert!(fix.summary.starts_with("Dropping an index of a partitioned table locks the table"), "{}", fix.summary);
    let sql = super::granted_suggested(&report.snapshot.server.engine, fix.sql.as_ref()).unwrap();
    assert!(sql.contains("SET lock_timeout = '2s';\nDROP INDEX public.events_tenant_idx"), "{sql}");
    assert!(!sql.contains("CONCURRENTLY"), "{sql}");
}

#[test]
fn an_index_with_another_operator_class_is_not_a_duplicate() {
    let mut s = snapshot();
    let plain = index(&s, "orders", "orders_note_idx", &["note"]);
    let mut pattern = index(&s, "orders", "orders_note_pattern_idx", &["note"]);
    pattern.reads = Some(500.0);
    s.indexes.push(plain.clone());
    s.indexes.push(pattern.clone());
    // Two plain indexes on the same column: one duplicates the other.
    assert!(ids(s.clone()).iter().any(|id| id.starts_with("duplicate-index:public.orders.orders_note")));
    // text_pattern_ops serves LIKE 'abc%', the default serves ORDER BY and ranges: neither duplicates the other.
    let at = s.indexes.len() - 1;
    s.indexes[at].opclasses = Some(vec!["text_pattern_ops".into()]);
    assert!(!ids(s).iter().any(|id| id.starts_with("duplicate-index:public.orders.orders_note")));
}

#[test]
fn a_partitions_copy_of_an_index_is_judged_at_its_parent() {
    let mut s = snapshot();
    for month in ["events_2026_08", "events_2026_09"] {
        s.tables.push(partition(&s, month));
        let mut copy = index(&s, month, &format!("{month}_tenant_idx"), &["tenant_id"]);
        copy.partition_of = Some("public.events_tenant_idx".into());
        s.indexes.push(copy);
        // The same index twice on a partition: the copy of the parent's, and the parent's other copy.
        let mut twin = index(&s, month, &format!("{month}_tenant_idx1"), &["tenant_id"]);
        twin.partition_of = Some("public.events_tenant_idx1".into());
        s.indexes.push(twin);
    }
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let on_partitions = |id: &str| id.contains("events_2026_");
    assert!(
        !report.findings.iter().any(|f| on_partitions(&f.id)),
        "{:?}",
        report.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
    let advice = {
        let report: &culprit_core::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        culprit_core::analysis::index_advice_in(&culprit_core::ResolvedReport::resolve(report, &roster).unwrap())
    };
    assert!(advice.notes.iter().any(|n| n.contains("4 indexes on partitions are left out")), "{:?}", advice.notes);
}

#[test]
fn a_foreign_key_on_a_partition_is_the_parents() {
    let mut s = snapshot();
    s.tables.push(partition(&s, "events_2026_09"));
    let mut fk = s.foreign_keys.first().expect("a foreign key").clone();
    fk.table = "events_2026_09".into();
    fk.columns = vec!["tenant_id".into()];
    fk.name = "events_2026_09_tenant_fk".into();
    s.foreign_keys.push(ForeignKey { ..fk });
    assert!(!ids(s).iter().any(|id| id.starts_with("unindexed-fk:public.events_2026_09")));
}
