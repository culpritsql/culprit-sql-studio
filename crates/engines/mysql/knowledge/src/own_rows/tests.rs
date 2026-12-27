use super::*;
use crate::session_memory::tests::observation;
use culprit_model::{
    MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_protocol::{
    CollectionTarget, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::test_support::{SavedRead, SavedRow},
};

type Fact = MysqlFact<(), (), ()>;

#[test]
fn an_allocation_belongs_to_a_plain_read_of_the_sessions_memory() {
    let point = observation("native-thread-1");
    let row = SavedRow {
        source: ObservedSourceId::new(point.source.clone()),
        key: point.key().unwrap(),
        scope: MeasurementScope::Server,
        identity: None,
    };
    let read = SavedRead {
        target: CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server-uuid"),
            native: NativeIdentity::new("native-server"),
        }),
        partition: SourcePartition::Target,
        source: point.source.clone(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Native(MysqlCaptureDataset::SessionMemory),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(point.source.clone(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let fact = Fact::SessionMemory(Box::new(point));
    let holds = |read: &SavedRead<MysqlCaptureDataset>, row: &SavedRow| {
        Fact::row_fits(read, RowsOf::Dataset(read.snapshot.dataset), RowView { own: Some(&fact), row }).unwrap()
    };
    assert_eq!(holds(&read, &row), RowFits::Yes);
    let followed = SavedRead { bare: false, ..read.clone() };
    assert_eq!(holds(&followed, &row), RowFits::No, "a read that followed one request");
    let named_twice = SavedRow { identity: Some(NativeIdentity::new("another thread")), ..row };
    assert_eq!(holds(&read, &named_twice), RowFits::No, "the envelope names another session than the row");
}
