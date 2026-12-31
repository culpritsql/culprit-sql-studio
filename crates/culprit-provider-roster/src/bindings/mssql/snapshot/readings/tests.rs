use super::attach_storage;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_core::{ObservationBody, SnapshotNative};
use culprit_model::Coverage;
use culprit_model::{coverage::SourceState, error_detail::CollectionStop, identity::DatabaseIdentity};
use culprit_mssql::operations::storage::{FILE_CAPACITY, LOG_CAPACITY, OperationalScan, SettledOperation};
use culprit_portable_roster::engine_ids;
use culprit_protocol::ObservationReadContext;
use std::time::SystemTime;

#[test]
fn a_rejected_storage_read_cannot_leave_live_charts_without_their_originals() {
    use culprit_model::resources::SequenceCapacity;
    use culprit_mssql::{
        operations::storage::{OperationalRows, SequenceReading},
        resources::space::SpaceReading,
        sources::SEQUENCE_CAPACITY,
    };
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/storage.native.json")))
            .unwrap();
    let allocation =
        SpaceReading { key: "filegroup:1".into(), space: serde_json::from_value(fixture["space"].clone()).unwrap() };
    let sequence = SequenceReading {
        key: "sequence:1".into(),
        capacity: SequenceCapacity {
            name: "order_no".into(),
            table: None,
            current: "5".into(),
            increment: "1".into(),
            minimum: "1".into(),
            maximum: "100".into(),
            cycles: false,
            allocated: true,
        },
    };
    for duplicated in [false, true] {
        let now = SystemTime::now();
        let spaces = if duplicated { vec![allocation.clone(), allocation.clone()] } else { vec![allocation.clone()] };
        let scan = OperationalScan {
            target: DatabaseIdentity::server(engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None).into(),
            context: ObservationReadContext::collector(now, now),
            read_complete: true,
            reads: vec![
                SettledOperation {
                    source: &FILE_CAPACITY,
                    result: Ok(OperationalRows::Files {
                        spaces,
                        files: vec![serde_json::from_value(fixture["file"].clone()).unwrap()],
                        unread_counts: Vec::new(),
                    }),
                },
                SettledOperation {
                    source: &SEQUENCE_CAPACITY,
                    result: Ok(OperationalRows::Sequences { rows: vec![sequence.clone()], all: 1 }),
                },
            ],
            suspect_pages: None,
            coverage: Coverage::default(),
        };
        let mut bound = SnapshotNative::empty(engine_ids::MSSQL);
        let (coverage, _) = attach_storage(&mut bound, scan);
        let observations = &bound.observations;
        let sequences: Vec<_> = observations.iter().filter_map(|row| row.body.sequence()).collect();
        assert_eq!(sequences, [&sequence.capacity]);
        let outcomes = coverage.outcomes();
        let files = outcomes.iter().find(|row| row.source == FILE_CAPACITY.name).unwrap();
        if duplicated {
            assert_eq!(observations.len(), 1);
            // The family returned rows before the aggregate storage receipt failed admission.
            assert_eq!(files.state, SourceState::Partial);
            assert!(files.reason.is_some());
        } else {
            assert_eq!(files.state, SourceState::Collected);
            assert!(files.reason.is_none());
            let [chart, sequence, stored] = observations.as_slice() else {
                panic!("expected chart, sequence, and storage read")
            };
            assert!(sequence.body.sequence().is_some());
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Storage(read))) = &stored.body else { panic!() };
            assert!(read.is_valid());
            assert_eq!(read.observations.len(), 2);
            assert!(read.projected_spaces().eq([chart.body.space().unwrap().clone()]));
        }
    }
}

#[test]
fn unconfirmed_operational_scan_preserves_incomplete_storage_read_and_unavailable_sources() {
    let now = SystemTime::now();
    let scan = OperationalScan {
        target: DatabaseIdentity::server(engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None).into(),
        context: ObservationReadContext::collector(now, now),
        read_complete: false,
        reads: [&LOG_CAPACITY, &FILE_CAPACITY]
            .into_iter()
            .map(|source| SettledOperation { source, result: Err(CollectionStop::CancellationUnconfirmed.error()) })
            .collect(),
        suspect_pages: None,
        coverage: Coverage::default(),
    };
    let mut bound = SnapshotNative::empty(engine_ids::MSSQL);
    attach_storage(&mut bound, scan);
    let [observation] = bound.observations.as_slice() else { panic!("expected one StorageRead observation") };
    let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Storage(read))) = &observation.body else {
        panic!("expected MssqlFact::Storage")
    };
    assert!(read.observations.is_empty());
    assert!(!read.read_complete);
    assert!(!read.sources.is_empty());
    assert!(read.sources.iter().all(|source| {
        source.state == SourceState::Unavailable && source.stopped == Some(CollectionStop::CancellationUnconfirmed)
    }));
}
