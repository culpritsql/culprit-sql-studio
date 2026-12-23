//! Counters of an index belong to a page wait only while both name the same partition and object.
use super::*;
use crate::catalog::index_operations::MssqlIndexCounter;
use crate::test_support::page_waits::with_index_operations as with_point;

#[test]
fn independent_index_points_keep_exact_values_unknown_reset_and_ended_or_changed_requests() {
    let original = with_point();
    for state in [PageWaitRequestState::SameStatement, PageWaitRequestState::Changed, PageWaitRequestState::Missing] {
        let mut row = original.clone();
        let check = row.after_check.as_mut().unwrap();
        check.request = state;
        check.wait = if state == PageWaitRequestState::SameStatement {
            PageWaitRelation::NoLongerObserved
        } else {
            row.statement_identity = None;
            row.plan_identity = None;
            PageWaitRelation::Unqualified
        };
        assert!(row.is_valid());
        assert_eq!(row.index_operations, original.index_operations);
        let roundtrip: PageWaitObservation = serde_json::from_str(&serde_json::to_string(&row).unwrap()).unwrap();
        assert_eq!(roundtrip, row);
    }
    let PageIndexOperations::Observed { counters, .. } = original.index_operations.unwrap() else { panic!() };
    assert_eq!(counters.counter(MssqlIndexCounter::PageIoLatchWaitMs), Some(Counter::new(0)));
    assert_eq!(counters.counter(MssqlIndexCounter::PageLatchWaitMs), Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(counters.counters[&MssqlIndexCounter::PageIoLatchWaits], None);
    assert_eq!(counters.reset, culprit_model::time::ResetMarker::Unknown);
}

#[test]
fn changed_catalog_keeps_a_counter_point_without_claiming_a_link_to_the_original_page() {
    let mut row = with_point();
    row.target = None;
    row.resolution = PageWaitResolution::ChangedMetadata;
    assert!(!row.is_valid(), "the checked link needs its target");
    let Some(PageIndexOperations::Observed { relation, .. }) = &mut row.index_operations else { panic!() };
    *relation = PageIndexOperationRelation::ChangedTarget;
    assert!(row.is_valid());
    let Some(PageIndexOperations::Observed { partition_id, object, relation, .. }) = &mut row.index_operations else {
        panic!()
    };
    *partition_id = None;
    *object = None;
    *relation = PageIndexOperationRelation::UnverifiedTarget;
    assert!(row.is_valid(), "missing catalog qualification preserves the independent native point");
}

#[test]
fn a_point_cannot_borrow_another_database_partition_catalog_or_clock() {
    for field in ["database", "partition", "object", "clock", "partition-number", "unbounded-id"] {
        let mut row = with_point();
        let Some(PageIndexOperations::Observed { observed_at, counters, partition_id, object, .. }) =
            &mut row.index_operations
        else {
            panic!()
        };
        match field {
            "database" => counters.identity.database_id = 6,
            "partition" => *partition_id = Some("9007199254740994".into()),
            "object" => {
                assert!(
                    object.as_mut().unwrap().qualifiers.insert("native-file".into(), "another-file".into()).is_some()
                );
            }
            "clock" => *observed_at = "2026-11-13T10:00:01Z".into(),
            "partition-number" => counters.identity.partition_number = 0,
            "unbounded-id" => *partition_id = Some(format!("{}1", "0".repeat(100))),
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{field}");
    }
    let mut row = with_point();
    row.request.scope = ActivityScopeBasis::OtherDatabase;
    row.target = None;
    row.resolution = PageWaitResolution::OutsideDatabase;
    let Some(PageIndexOperations::Observed { relation, .. }) = &mut row.index_operations else { panic!() };
    *relation = PageIndexOperationRelation::UnverifiedTarget;
    assert!(!row.is_valid(), "unlinked counters still need their observed database context");
}
