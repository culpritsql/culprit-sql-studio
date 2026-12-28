//! An admitted read remains attached to the original database and scan.
use super::{
    super::{completed_spills, labels},
    context,
};
use crate::{
    facts::scan,
    plan_capture::cache::CacheRead,
    test_support::saved::{Source, capture, scan::Scan},
};
use culprit_protocol::{
    DatasetFields,
    capture_history::RecordedRead,
    captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotRead},
};

fn empty_read<Row>(description: Source, id: &str) -> Box<CapturedSnapshotRead<Source, Row>> {
    let origin = CapturedSnapshotOrigin::captured(&description, capture(id), vec![]).unwrap();
    Box::new(CapturedSnapshotRead { origin, description, observations: vec![], read_complete: true })
}

#[test]
fn the_same_pool_capture_is_idempotent_and_a_different_one_cannot_replace_it() {
    let source = Source::snapshot(context(), DatasetFields::Settings, "pool-settings", 0, true);
    let mut scan = Scan::new(&source.context.target);
    let original = empty_read(source.clone(), "first");
    labels::keep_pool_settings(&mut scan, original.clone()).unwrap();
    labels::keep_pool_settings(&mut scan, original.clone()).unwrap();
    assert!(labels::keep_pool_settings(&mut scan, empty_read(source, "second")).is_err());
    let Some(RecordedRead::Captured { read }) = scan::pool_settings(&scan) else { panic!("missing pool capture") };
    assert!(read == &original);
}

#[test]
fn only_one_runtime_capture_for_the_scanned_database_can_fill_its_slot() {
    let source = super::cache::description(CacheRead::Runtime, 0);
    let mut other = Scan::new(&context().target);
    let mut scan = Scan::new(&source.context.target);
    let original = empty_read(source.clone(), "first");
    assert!(completed_spills::keep(&mut other, original.clone()).is_err());
    assert!(scan::cached_runtime(&other).is_none());
    assert!(completed_spills::keep(&mut scan, empty_read(source.clone(), "")).is_err());
    assert!(scan::cached_runtime(&scan).is_none());

    completed_spills::keep(&mut scan, original).unwrap();
    let first = scan::cached_runtime(&scan).unwrap().read_id().unwrap();
    assert!(completed_spills::keep(&mut scan, empty_read(source, "another")).is_err());
    assert_eq!(scan::cached_runtime(&scan).unwrap().read_id().unwrap(), first);
}
