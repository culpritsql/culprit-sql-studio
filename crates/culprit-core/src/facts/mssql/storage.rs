//! Bind captured SQL Server storage rows to the native observation union.
use crate::{Observation, ObservationBody, SnapshotNative, facts::MssqlFact};
use culprit_model::Coverage;
use culprit_mssql::{
    operations::storage::{FILE_CAPACITY, OperationalSample, OperationalScan, SequenceReading},
    resources::{files::MssqlDatabaseFile, space::SpaceReading},
    suspect_pages::SuspectPagesRead,
};

impl OperationalSample for Observation {
    fn allocation_sample(source: &str, reading: SpaceReading) -> Self {
        Self::sample(source, reading.key, ObservationBody::OperationalSpace(reading.space))
    }
    fn file_sample(source: &str, key: String, file: MssqlDatabaseFile) -> Self {
        Self::engine_sample(source, key, MssqlFact::MssqlDatabaseFile(Box::new(file)).into())
    }
    fn sequence_sample(source: &str, reading: SequenceReading) -> Self {
        Self::sample(source, reading.key, ObservationBody::Sequence(reading.capacity))
    }
}

impl SnapshotNative {
    pub(super) fn bind_storage(&mut self, scan: OperationalScan) -> (Coverage, Option<SuspectPagesRead>) {
        let evidence = scan.into_evidence();
        if let Some(read) = &evidence.storage {
            self.observations.extend(read.projected_spaces().map(Observation::from_space));
        }
        self.observations.extend(evidence.sequences.into_iter().map(Observation::from_sequence));
        if let Some(read) = evidence.storage {
            self.observations.push(Observation::database(
                FILE_CAPACITY.name,
                ObservationBody::Engine(MssqlFact::Storage(Box::new(read)).into()),
            ));
        }
        (evidence.coverage, evidence.suspect_pages)
    }
}

#[cfg(test)]
mod tests {
    use crate::SnapshotNative;
    use crate::{
        ObservationBody,
        facts::{EngineFact, MssqlFact},
    };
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
        let fixture: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/storage.native.json"
        )))
        .unwrap();
        let allocation = SpaceReading {
            key: "filegroup:1".into(),
            space: serde_json::from_value(fixture["space"].clone()).unwrap(),
        };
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
            let spaces =
                if duplicated { vec![allocation.clone(), allocation.clone()] } else { vec![allocation.clone()] };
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
                        result: Ok(OperationalRows::Sequences(vec![sequence.clone()])),
                    },
                ],
                suspect_pages: None,
                coverage: Coverage::default(),
            };
            let mut bound = SnapshotNative::empty(engine_ids::MSSQL);
            let (coverage, _) = bound.bind_storage(scan);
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
                let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Storage(read))) = &stored.body else {
                    panic!()
                };
                assert!(read.is_valid());
                assert_eq!(read.observations.len(), 2);
                assert!(read.projected_spaces().eq([chart.body.space().unwrap().clone()]));
            }
        }
    }

    #[test]
    fn even_empty_operational_batches_keep_their_declared_native_population() {
        use culprit_mssql::operations::storage::OperationalRows;
        use culprit_mssql::sources::SEQUENCE_CAPACITY;

        let files = || OperationalRows::Files { spaces: Vec::new(), files: Vec::new(), unread_counts: Vec::new() };
        let sequences = || OperationalRows::Sequences(Vec::new());
        assert!(files().into_samples::<crate::Observation>(FILE_CAPACITY.name).unwrap().is_empty());
        assert!(files().into_samples::<crate::Observation>(LOG_CAPACITY.name).is_err());
        assert!(sequences().into_samples::<crate::Observation>(SEQUENCE_CAPACITY.name).unwrap().is_empty());
        assert!(sequences().into_samples::<crate::Observation>(FILE_CAPACITY.name).is_err());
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
        bound.bind_storage(scan);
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
}
