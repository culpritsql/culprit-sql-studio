//! Bind captured SQL Server storage rows to the native observation union.
use crate::{Observation, ObservationBody, facts::MssqlFact, telemetry::StorageRead};
use culprit_model::{Coverage, MeasurementScope, StateSourceCoverage};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_mssql::{
    operations::storage::{FILE_CAPACITY, OperationalRows, OperationalScan},
    resources::space::SpaceReading,
};

pub fn bind_operational_rows(source: &str, rows: OperationalRows) -> Result<Vec<Observation>> {
    let space = |reading: SpaceReading| {
        let point = Observation::sample(source, reading.key, ObservationBody::OperationalSpace(reading.space));
        point.is_valid().then_some(point).ok_or_else(culprit_mssql::row::invalid_data)
    };
    Ok(match rows {
        OperationalRows::Spaces(rows) => rows.into_iter().map(space).collect::<Result<_>>()?,
        OperationalRows::Files { spaces, files } => spaces
            .into_iter()
            .map(space)
            .chain(files.into_iter().map(|file| {
                Ok(Observation::sample(
                    source,
                    file.key()?,
                    ObservationBody::Engine(MssqlFact::MssqlDatabaseFile(Box::new(file)).into()),
                ))
            }))
            .collect::<Result<_>>()?,
        OperationalRows::Sequences(rows) => rows
            .into_iter()
            .map(|row| Observation::sample(source, row.key, ObservationBody::Sequence(row.capacity)))
            .collect(),
        // The scan retains this read directly. Only selected capture needs a custody row.
        OperationalRows::SuspectPages(_) => Vec::new(),
    })
}

fn append_observations(observations: &mut Vec<Observation>, database: &str, facts: OperationalRows, source: &str) {
    match facts {
        OperationalRows::Spaces(facts) | OperationalRows::Files { spaces: facts, .. } => {
            observations.extend(
                facts.into_iter().filter_map(|fact| fact.project(source, database)).map(Observation::from_space),
            );
        }
        OperationalRows::Sequences(sequences) => {
            observations.extend(sequences.into_iter().map(|fact| Observation::from_sequence(fact.capacity)))
        }
        // Editable status/history rows are retained independently in the typed suspect-pages read.
        // They are neither cumulative failure events nor evidence of current physical corruption.
        OperationalRows::SuspectPages(_) => {}
    }
}
pub struct BoundOperationalScan {
    pub observations: Vec<Observation>,
    pub suspect_pages: Option<culprit_mssql::suspect_pages::SuspectPagesRead>,
    pub coverage: Coverage,
}

pub fn bind_operational_scan(database: &str, scan: OperationalScan) -> BoundOperationalScan {
    let mut coverage = scan.coverage;
    let mut points = Vec::new();
    let mut sources = Vec::new();
    let mut observations = Vec::new();
    for read in scan.reads {
        let source = read.source;
        let result = read.result.and_then(|facts| {
            let originals = bind_operational_rows(source.name, facts.clone())?;
            Ok((facts, originals))
        });
        if StorageRead::recognizes(source.name) {
            sources.push(match &result {
                Ok((facts, _)) => StateSourceCoverage::collected(source.name.into(), facts.row_count() as u32),
                Err(error) => StateSourceCoverage::unavailable(
                    source.name.into(),
                    error.code,
                    Some(CollectionStop::from_error(error)),
                ),
            });
        }
        if let Some((facts, originals)) = coverage.read(source, result) {
            coverage.completed(source, facts.row_count());
            points.extend(originals.into_iter().filter(|row| StorageRead::recognizes(&row.source)));
            append_observations(&mut observations, database, facts, source.name);
        }
    }
    let result = scan.context.and_then(|context| {
        let read = StorageRead {
            target: scan.target,
            context,
            sources,
            observations: points,
            read_complete: scan.read_complete,
        };
        read.is_valid().then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
    });
    match result {
        Ok(read) => observations.push(Observation::new(
            FILE_CAPACITY.name,
            MeasurementScope::Database,
            ObservationBody::Engine(MssqlFact::Storage(Box::new(read)).into()),
        )),
        Err(error) => {
            coverage.source_failed(&FILE_CAPACITY, &error);
        }
    }
    BoundOperationalScan { observations, suspect_pages: scan.suspect_pages, coverage }
}

#[cfg(test)]
mod tests {
    use super::bind_operational_scan;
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
            let bound = bind_operational_scan("sample", scan);
            let observations = &bound.observations;
            let sequences: Vec<_> = observations.iter().filter_map(|row| row.body.sequence()).collect();
            assert_eq!(sequences, [&sequence.capacity]);
            let outcomes = bound.coverage.outcomes();
            let state = outcomes.iter().find(|row| row.source == FILE_CAPACITY.name).unwrap().state;
            if duplicated {
                assert_eq!(state, SourceState::Unavailable);
                assert_eq!(observations.len(), 1);
            } else {
                assert_eq!(state, SourceState::Collected);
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
        let bound = bind_operational_scan("sample", scan);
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
