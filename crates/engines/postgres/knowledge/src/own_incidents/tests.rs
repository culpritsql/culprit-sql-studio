use super::*;
use crate::{
    backend_activity::BackendPoint,
    operational::{ARCHIVER_SOURCE, CounterReadContext, decode_values},
    replication::slot_source,
    timescale::jobs::evidence::{TimescaleContinuousAggregate, TimescaleJobPoint, TimescaleJobState},
};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity, StateSourceCoverage,
    native_counters::NativeCounterSet, replication::NativeReplicationSample,
};
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::test_support::{SavedRead, SavedRow},
};

const AT: &str = "2026-01-02T03:04:00Z";
type Facts = PostgresFact<(), (), BackendPoint, (), (), ()>;
type Source = SavedRead<PostgresDataset>;

fn snapshot(dataset: DatasetFields<PostgresDataset>, name: &str) -> Source {
    Source {
        target: DatabaseIdentity::server(crate::ID, "shop", "db.example.test", 5432, None).into(),
        partition: SourcePartition::Target,
        source: name.into(),
        bare: true,
        continuity: SourceContinuity::Unverified,
        snapshot: StateSnapshotDescription {
            dataset,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(name.into(), 1)],
        },
    }
}

enum Point<'a> {
    Counters(&'a NativeCounterSet),
    Aggregate(&'a TimescaleContinuousAggregate),
    Job(&'a TimescaleJobState),
}

struct Record<'a> {
    header: SavedRow,
    point: Point<'a>,
}

impl Record<'_> {
    fn row(&self) -> IncidentRow<'_, Facts, Self> {
        IncidentRow::Operational(RowView { own: None, row: self })
    }
}

impl StoredRow for Record<'_> {
    fn sample(&self) -> ObservedSample<'_> {
        self.header.sample()
    }
    fn is_valid(&self) -> bool {
        self.header.is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        match self.point {
            Point::Counters(point) => Some(SharedBody::Counters(point)),
            Point::Aggregate(_) | Point::Job(_) => None,
        }
    }
}

impl SchedulerRow for Record<'_> {
    fn scheduler_point(&self) -> Option<(&str, &str, TimescaleJobPoint<'_>)> {
        let point = match self.point {
            Point::Counters(_) => return None,
            Point::Aggregate(point) => TimescaleJobPoint::Aggregate(point),
            Point::Job(point) => TimescaleJobPoint::State(point),
        };
        Some((self.header.source.as_str(), &self.header.key, point))
    }
}

fn slot(status: &str) -> NativeReplicationSample {
    let properties =
        [("kind", "slot"), ("name", "orders"), ("slot_name", "orders"), ("observed_at", AT), ("wal_status", status)]
            .map(|(key, value)| (key.into(), value.into()))
            .into();
    let mut slot = NativeReplicationSample::new(NativeCounterSet {
        identity: NativeIdentity::new(slot_source()).qualified("native_id", "orders"),
        scope: MeasurementScope::Server,
        properties,
        counters: vec![],
        ratios: vec![],
        ratio_gaps: vec![],
    })
    .unwrap();
    slot.slot_name = Some("orders".into());
    slot
}

#[test]
fn only_the_slot_family_can_open_and_close_a_wal_loss() {
    let mut source = snapshot(DatasetFields::Replication, slot_source());
    source.bare = false;
    let read = IncidentRead { source: &source, dataset: DatasetFields::Replication, recorded: Recorded::Acquisition };
    let replica =
        |point| IncidentRow::<Facts, Record>::Replica { source: slot_source(), sample: ReplicaSample::Shared(point) };
    let loss = slot("lost");
    let lost = replica(&loss);
    assert!(matches!(Facts::incident(Family::Slots, &read, &lost),
        Some(PostgresDiagnosticIncident::SlotLost(loss)) if loss.slot == "orders"));
    assert!(Facts::incident(Family::Database, &read, &lost).is_none());
    assert!(!Facts::is_over(Family::Slots, &read, &lost));

    let recovery = slot("reserved");
    let usable = replica(&recovery);
    assert!(Facts::is_over(Family::Slots, &read, &usable));
    assert!(!Facts::is_over(Family::Database, &read, &usable));
    assert!(Facts::incident(Family::Slots, &read, &usable).is_none());
}

#[test]
fn an_archive_failure_must_belong_to_the_recorded_counter_identity() {
    let source = snapshot(DatasetFields::Operational, ARCHIVER_SOURCE);
    let read = IncidentRead { source: &source, dataset: DatasetFields::Operational, recorded: Recorded::Nothing };
    let wal = "000000010000000000000007";
    let counters = decode_values(
        ARCHIVER_SOURCE,
        serde_json::json!({"failed_count": 1, "last_failed_time": AT, "last_failed_wal": wal}),
        CounterReadContext {
            database_oid: "5",
            started_at: "2026-01-01T00:00:00Z",
            block_bytes: 8192,
            version: 160_000,
        },
    )
    .unwrap();
    let mut record = Record {
        header: SavedRow {
            source: ObservedSourceId::new(ARCHIVER_SOURCE),
            key: counters.key().unwrap(),
            scope: counters.scope,
            identity: None,
        },
        point: Point::Counters(&counters),
    };
    assert!(matches!(Facts::incident(Family::Archiver, &read, &record.row()),
        Some(PostgresDiagnosticIncident::ArchiveFailure(failure)) if failure.wal == wal));
    record.header.key =
        NativeIdentity::new(ARCHIVER_SOURCE).qualified("postmaster_started_at", "2025-01-01T00:00:00Z").key().unwrap();
    assert!(Facts::incident(Family::Archiver, &read, &record.row()).is_none());
}

/// A schedule takes only reads with an approval, and each of them records its server.
#[test]
fn a_capture_that_names_its_server_can_open_the_same_incidents() {
    for (dataset, families) in [
        (DatasetFields::Cleanup, &[Family::Cleanup][..]),
        (DatasetFields::Sequences, &[Family::Sequences]),
        (DatasetFields::Operational, &[Family::Database, Family::Archiver]),
    ] {
        let source = snapshot(dataset, "any");
        for recorded in [Recorded::Nothing, Recorded::Acquisition] {
            let read = IncidentRead { source: &source, dataset, recorded };
            assert_eq!(<Facts as OwnIncidents<Source, Record>>::families(&read), families, "{dataset:?}");
        }
    }
}

#[test]
fn an_incomplete_cleanup_roster_cannot_fall_back_to_individual_rows() {
    let source = snapshot(DatasetFields::Cleanup, "pg_stat_activity");
    let read = IncidentRead { source: &source, dataset: DatasetFields::Cleanup, recorded: Recorded::Nothing };
    let roster = |family| <Facts as OwnIncidents<Source, Record>>::incidents_of_all(family, &read, &[None]);
    assert!(roster(Family::Cleanup).unwrap().is_empty());
    assert!(roster(Family::Database).is_none());
}

mod timescale;
