//! Bind captured SQL Server storage rows to the native observation union.
use crate::{
    Observation, ObservationBody, Result,
    facts::MssqlFact,
    operations::{SpacePart, SpaceUsage},
    telemetry::{CollectionStop, StorageRead},
};
use culprit_model::{Coverage, FileKind, MeasurementScope, StateSourceCoverage};
use culprit_mssql::{
    operations::storage::{FILE_CAPACITY, OperationalRows, OperationalScan},
    resources::space::{SpaceAllocation, SpaceReading, filegroup_name, log_name, tempdb_name},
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

fn tempdb_parts(parts: &[SpaceAllocation]) -> Vec<SpacePart> {
    parts
        .iter()
        .filter_map(|part| {
            part.bytes
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok())
                .map(|bytes| SpacePart { name: part.kind.label(), bytes: bytes as f64 })
        })
        .collect()
}
fn space(database: &str, reading: SpaceReading, source: &str) -> Option<SpaceUsage> {
    let fact = reading.space;
    let name = match fact.kind {
        FileKind::Log => log_name(database),
        FileKind::Temp => tempdb_name(),
        _ => filegroup_name(database, fact.native_name.as_deref()?),
    };
    Some(SpaceUsage {
        origin: Some(crate::telemetry::StoragePointRef { source: source.into(), key: reading.key }),
        name,
        kind: fact.kind,
        scope: fact.scope,
        total_bytes: fact.total_bytes.as_deref()?.parse::<u64>().ok()? as f64,
        used_bytes: fact.used_bytes.as_deref()?.parse::<u64>().ok()? as f64,
        parts: tempdb_parts(&fact.parts),
        growth_enabled: fact.growth_enabled,
        limit_bytes: fact.limit_bytes.as_deref().and_then(|value| value.parse::<u64>().ok()).map(|value| value as f64),
        reuse_wait: fact.reuse_wait,
    })
}
fn append_observations(observations: &mut Vec<Observation>, database: &str, facts: OperationalRows, source: &str) {
    match facts {
        OperationalRows::Spaces(facts) | OperationalRows::Files { spaces: facts, .. } => {
            observations.extend(
                facts.into_iter().filter_map(|fact| space(database, fact, source)).map(Observation::from_space),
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
