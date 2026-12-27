//! What an earlier scan of the same indexes gives this one.
use super::IndexPopulation;
use crate::catalog::index_operations::contention::IndexContention;
use culprit_check_kit::own_history::CountedSince;
use culprit_model::{
    catalog::IndexStat,
    identity::{DatabaseIdentity, NativeIdentity, ScanReference, SharedResourceIdentity, SharedResourceKind},
    time::ResetMarker,
};

fn index(table: &str, name: &str) -> IndexStat {
    serde_json::from_value(serde_json::json!({
        "schema": "shop", "table": table, "name": name, "kind": "NONCLUSTERED", "columns": ["id"], "include": [],
        "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": false,
    }))
    .unwrap()
}

fn counted(waits: f64, escalations: f64) -> IndexContention {
    IndexContention {
        source_owner: Some(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("member-a"),
        }),
        reset: ResetMarker::Generation("generation-1".into()),
        row_lock_waits: waits,
        row_lock_wait_ms: waits * 2.0,
        lock_escalations: escalations,
        ..Default::default()
    }
}

/// A scan at this hour with these indexes, and with the counters of each that has some.
fn scan(hour: u32, rows: &[(IndexStat, Option<IndexContention>)]) -> IndexPopulation<'_> {
    let database = DatabaseIdentity::server(crate::ID, "shop", "sql.invalid", 1433, None);
    let reference = ScanReference {
        id: Some(format!("scan-{hour}")),
        taken_at: format!("2026-11-14T{hour}:00:00Z"),
        database: Some(database),
    };
    IndexPopulation::from_scan(reference, rows.iter().map(|(index, own)| (index, own.as_ref())))
}

const NOTHING: CountedSince = CountedSince { comparable: false, unchanged: false };
const QUIET: CountedSince = CountedSince { comparable: true, unchanged: true };
const GREW: CountedSince = CountedSince { comparable: true, unchanged: false };

#[test]
fn lock_waits_and_escalations_each_say_for_themselves_whether_an_earlier_scan_is_quiet() {
    let rows = |waits, escalations| [(index("orders", "a"), Some(counted(waits, escalations)))];
    let (before, later) = (rows(5.0, 5.0), rows(5.0, 6.0));
    let (before, later) = (scan(10, &before), scan(11, &later));
    assert_eq!((later.locks_since(&before), later.escalations_since(&before)), (QUIET, GREW));
    assert_eq!((before.locks_since(&later), before.escalations_since(&later)), (NOTHING, NOTHING), "it came later");
    assert_eq!(later.locks_from(&before).unwrap().taken_at, "2026-11-14T10:00:00Z");
    let start = later.escalations_from(&before).unwrap();
    assert_eq!(start.since(&later, "shop", "orders"), Some(1.0));
}

#[test]
fn an_index_that_the_earlier_scan_did_not_count_takes_its_table_out_of_the_escalations() {
    let known = (index("orders", "a"), Some(counted(5.0, 5.0)));
    let added = (index("orders", "b"), Some(counted(0.0, 0.0)));
    let (before, later) = ([known.clone()], [known, added]);
    let (before, later) = (scan(10, &before), scan(11, &later));
    assert_eq!(later.locks_since(&before), GREW, "nobody knows what the new index counted before");
    assert_eq!(later.locks_from(&before).unwrap().indexes.len(), 1);
    assert_eq!(later.escalations_since(&before), NOTHING, "a part of a table is no total");
    assert!(later.escalations_from(&before).is_none());
}

#[test]
fn a_scan_without_counters_starts_nothing() {
    let (before, later) = ([(index("orders", "a"), None)], [(index("orders", "a"), Some(counted(5.0, 5.0)))]);
    let (before, later) = (scan(10, &before), scan(11, &later));
    assert_eq!((later.locks_since(&before), later.escalations_since(&before)), (NOTHING, NOTHING));
    assert!(later.locks_from(&before).is_none() && later.escalations_from(&before).is_none());
}
