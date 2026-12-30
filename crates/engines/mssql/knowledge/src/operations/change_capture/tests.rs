//! Which reads of change data capture and of the change feed are taken as such.
use super::*;
use culprit_protocol::{DatasetFields, StateSnapshotDescription};

type Header = StateSnapshotDescription<DatasetFields<MssqlDataset>>;

/// A read of all three sources of this family, each with as many rows as it can return.
fn header(family: MssqlChangeCaptureFamily) -> Header {
    let sources = family.sources();
    let sources: Vec<_> = (0..sources.len())
        .map(|index| StateSourceCoverage::collected(sources[index].into(), family.maximum(index) as u32))
        .collect();
    Header {
        dataset: DatasetFields::Native(family.dataset()),
        observed_from: "2026-10-01T12:00:00Z".into(),
        observed_until: "2026-10-01T12:00:05Z".into(),
        records: sources.iter().map(|source| source.records).sum(),
        sources,
    }
}

#[test]
fn a_header_needs_its_own_dataset_and_all_three_of_its_sources() {
    use MssqlChangeCaptureFamily::{Cdc, ChangeFeed};
    for (family, other) in [(Cdc, ChangeFeed), (ChangeFeed, Cdc)] {
        let refused = |change: fn(&mut Header)| {
            let mut changed = header(family);
            change(&mut changed);
            !family.accepts_header(&changed)
        };
        assert!(family.accepts_header(&header(family)));
        assert!(!other.accepts_header(&header(family)));
        assert!(refused(|header| header.dataset = DatasetFields::Operational));
        assert!(refused(|header| std::mem::swap(&mut header.observed_from, &mut header.observed_until)));
        assert!(refused(|header| {
            let left_out = header.sources.pop().unwrap();
            header.records -= left_out.records;
        }));
        assert!(refused(|header| {
            header.sources[1].records += 1;
            header.records += 1;
        }));
        assert!(refused(|header| header.sources[2].source = "another-source".into()));
    }
}

#[test]
fn a_saved_read_counts_only_for_a_database_of_this_engine_that_is_known() {
    use culprit_model::{DatabaseIdentity, EngineId};
    let family = MssqlChangeCaptureFamily::Cdc;
    let header = header(family);
    let counts = |engine: EngineId, incarnation: Option<&str>| {
        let mut database = DatabaseIdentity::server(engine, "app", "fixture.invalid", 1433, None);
        database.incarnation = incarnation.map(Into::into);
        let context = NativeReadContext {
            target: database.into(),
            partition: culprit_protocol::SourcePartition::Target,
            observed_from: header.observed_from.clone(),
            observed_until: header.observed_until.clone(),
            database_writable: Some(true),
        };
        ChangeCaptureRead::from_snapshot(family, &header, context, &SourceContinuity::Unverified, true).is_ok()
    };
    assert!(counts(crate::ID, Some("created")));
    assert!(!counts(crate::ID, None));
    assert!(!counts(EngineId::from_static("another-engine"), Some("created")));
}
