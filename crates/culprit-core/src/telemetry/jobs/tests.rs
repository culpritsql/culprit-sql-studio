use super::{CollectionDescription, SnapshotDataset, SourceObservation};
use crate::telemetry::TelemetryCollection;

/// The native scope, not the label beside it, decides what a scheduler capture holds.
pub(super) fn assert_jobs_capture(source: &CollectionDescription) {
    let SourceObservation::Snapshot { scope: Some(scope), .. } = &source.observation else {
        panic!("a scheduler capture records its native scope")
    };
    assert!(scope.is_jobs_scope());
    assert!(source.observation.covers_request());
    let mut mislabelled = source.observation.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut mislabelled else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert_eq!(mislabelled.collection(), TelemetryCollection::Snapshot(SnapshotDataset::Jobs));
    assert!(!mislabelled.covers_request());
}
