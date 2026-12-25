use super::{SavedSource, ScanUse};
use crate::{DatasetFields, TelemetryCollection};
use culprit_model::derived_diagnosis::EvidenceUse;

#[test]
fn only_what_culprit_writes_about_itself_is_no_saved_source() {
    let of = |collection: TelemetryCollection<DatasetFields<u8>>| SavedSource::of(collection);
    assert_eq!(of(TelemetryCollection::QueryHistory), Some(SavedSource::QueryHistory));
    assert_eq!(of(TelemetryCollection::ResourceHistory), Some(SavedSource::ResourceHistory));
    assert_eq!(of(TelemetryCollection::DeadlockHistory), Some(SavedSource::DeadlockHistory));
    assert_eq!(of(TelemetryCollection::Activity), Some(SavedSource::Activity));
    assert_eq!(
        of(TelemetryCollection::Snapshot(DatasetFields::Native(3))),
        Some(SavedSource::Snapshot(DatasetFields::Native(3)))
    );
    for own in [
        TelemetryCollection::Diagnostics,
        TelemetryCollection::DerivedDiagnosis,
        TelemetryCollection::CollectorConnections,
    ] {
        assert_eq!(of(own), None);
    }
}

#[test]
fn a_source_keeps_its_kind_and_refuses_a_dataset_of_another_engine() {
    let native = |source: SavedSource<u8>| source.try_map_native(|native| (native == 3).then_some("own"));
    assert_eq!(native(SavedSource::QueryHistory), Some(SavedSource::QueryHistory));
    assert_eq!(native(SavedSource::ResourceHistory), Some(SavedSource::ResourceHistory));
    assert_eq!(native(SavedSource::DeadlockHistory), Some(SavedSource::DeadlockHistory));
    assert_eq!(native(SavedSource::Activity), Some(SavedSource::Activity));
    assert_eq!(
        native(SavedSource::Snapshot(DatasetFields::Native(3))),
        Some(SavedSource::Snapshot(DatasetFields::Native("own")))
    );
    assert_eq!(native(SavedSource::Snapshot(DatasetFields::Native(4))), None);
}

#[test]
fn mapping_an_answer_changes_only_what_the_engine_reads() {
    assert_eq!(ScanUse::Read(2).map(|read| read + 1), ScanUse::Read(3));
    for other in [
        ScanUse::Shared,
        ScanUse::Registered,
        ScanUse::EvidenceOnly(EvidenceUse::Report),
        ScanUse::awaits([culprit_model::CheckId::parse("some-check").unwrap()]),
        ScanUse::NotCollected,
    ] {
        assert_eq!(other.clone().map(|read: i32| read + 1), other);
    }
}
