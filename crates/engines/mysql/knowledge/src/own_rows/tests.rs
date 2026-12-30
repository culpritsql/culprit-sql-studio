use super::*;
use crate::{incidents::MysqlIncidentFamily, session_memory::tests::observation};
use culprit_check_kit::own_incidents::{IncidentRead, IncidentRow, OwnIncidents, Recorded};
use culprit_model::{
    MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    StateSourceCoverage, native_counters::NativeCounterSet,
};
use culprit_protocol::{
    CollectionTarget, ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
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

/// A row with counters, from the part of the read that its envelope names.
struct CounterRow {
    source: ObservedSourceId,
    key: String,
    counters: NativeCounterSet,
}

impl StoredRow for CounterRow {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, self.counters.scope)
    }
    fn is_valid(&self) -> bool {
        self.sample().is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        Some(SharedBody::Counters(&self.counters))
    }
}

/// Whether a saved row belongs to the read and whether it opens an incident are two rules, and both ask which part of the
/// read the row is from.
#[test]
fn a_group_that_stands_still_is_saved_and_opens_its_incident_only_from_the_list_of_the_groups() {
    let read = SavedRead {
        target: CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server-uid"),
            native: NativeIdentity::new("native-server"),
        }),
        partition: SourcePartition::Target,
        source: "mariadb.thread-pool".into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Native(MysqlCaptureDataset::ThreadPool),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let group = MariadbThreadGroup { group: 2, active: 2, standby: 1, queued: 4, stalled: true };
    let whole = group.counters().unwrap();
    let mut without_a_gauge = whole.clone();
    without_a_gauge.counters.pop();
    for (source, counters, is_right) in [
        (MARIADB_THREAD_POOL_GROUPS, whole.clone(), true),
        ("information_schema.thread_pool_queues", whole, false),
        (MARIADB_THREAD_POOL_GROUPS, without_a_gauge, false),
    ] {
        let row = CounterRow { source: ObservedSourceId::new(source), key: counters.key().unwrap(), counters };
        let view = || RowView { own: None::<&Fact>, row: &row };
        let fits = Fact::row_fits(&read, RowsOf::Dataset(read.snapshot.dataset), view()).unwrap();
        assert_eq!(fits, RowFits::from(is_right), "{source}: {:?}", row.counters);
        let of = IncidentRead { source: &read, dataset: read.snapshot.dataset, recorded: Recorded::Nothing };
        let opened = Fact::incident(MysqlIncidentFamily::ThreadPool, &of, &IncidentRow::Operational(view()));
        assert_eq!(opened.is_some(), is_right, "{source}: {:?}", row.counters);
    }
}
