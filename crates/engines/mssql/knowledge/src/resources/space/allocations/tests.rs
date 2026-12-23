//! A chart keeps its rounded numbers unless the server's own row says exactly the same.
use super::*;
use crate::resources::space::{SpaceAllocation, SpaceAllocationKind, StoragePopulation};
use culprit_model::{
    FileKind,
    resources::{FileScope, SpacePart, StoragePointRef},
};

fn native() -> OperationalSpace {
    OperationalSpace {
        kind: FileKind::Log,
        population: StoragePopulation::DatabaseTransactionLog,
        observed_at: "2026-01-01T00:00:00Z".into(),
        database: Some("shop".into()),
        scope: FileScope::Database,
        native_name: None,
        total_bytes: Some(Counter::new(4096)),
        used_bytes: Some(Counter::new(1024)),
        limit_bytes: Some(Counter::new(8192)),
        growth_enabled: Some(true),
        reuse_wait: Some("CHECKPOINT".into()),
        parts: vec![SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some(Counter::new(512)) }],
    }
}

fn chart() -> SpaceUsage {
    SpaceUsage {
        origin: Some(StoragePointRef { source: "log-space".into(), key: "log".into() }),
        parts: vec![SpacePart { name: "user objects".into(), name_token: None, bytes: 512.0 }],
        name: "transaction log".into(),
        name_token: None,
        kind: FileKind::Log,
        scope: FileScope::Database,
        total_bytes: 4096.0,
        used_bytes: 1024.0,
        growth_enabled: Some(true),
        limit_bytes: Some(8192.0),
        reuse_wait: Some("CHECKPOINT".into()),
    }
}

#[test]
fn a_chart_of_the_same_measurement_shows_the_exact_bytes() {
    let exact = original_bytes(&native(), &chart()).unwrap();
    assert_eq!(exact.total_bytes, Counter::new(4096));
    assert_eq!(exact.used_bytes, Counter::new(1024));
    assert_eq!(exact.limit_bytes, Some(Counter::new(8192)));
}

#[test]
fn a_chart_that_differs_in_one_fact_belongs_to_another_measurement() {
    let changes: [(&str, fn(&mut SpaceUsage)); 9] = [
        ("kind", |chart| chart.kind = FileKind::Data),
        ("scope", |chart| chart.scope = FileScope::Server),
        ("total", |chart| chart.total_bytes = 4097.0),
        ("used", |chart| chart.used_bytes = 1025.0),
        ("limit", |chart| chart.limit_bytes = None),
        ("growth", |chart| chart.growth_enabled = Some(false)),
        ("reuse wait", |chart| chart.reuse_wait = Some("NOTHING".into())),
        ("a part", |chart| chart.parts[0].bytes = 513.0),
        ("number of parts", |chart| chart.parts.clear()),
    ];
    for (fact, change) in changes {
        let mut chart = chart();
        change(&mut chart);
        assert!(original_bytes(&native(), &chart).is_none(), "{fact}");
    }
}

#[test]
fn free_log_space_needs_both_numbers_and_never_goes_below_zero() {
    let free = |total: Option<u64>, used: Option<u64>| {
        let space =
            OperationalSpace { total_bytes: total.map(Counter::new), used_bytes: used.map(Counter::new), ..native() };
        tempdb_log_free_bytes(&space).map(Counter::get)
    };
    assert_eq!(free(Some(4096), Some(1024)), Some(3072));
    assert_eq!(free(Some(4096), Some(4096)), Some(0));
    assert_eq!(free(Some(4096), Some(4097)), None);
    assert_eq!(free(None, Some(1024)), None);
    assert_eq!(free(Some(4096), None), None);
}
