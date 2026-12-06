//! Native operational reads and their application projection share facts, not rendered labels.
pub(crate) mod native;
use crate::{conn::Pool, probe::Probe, read::ReadSession};
use culprit_core::{
    Coverage, DatabaseIdentity, FileKind, MeasurementScope, Observation, ObservationBody, ServerInfo,
    operations::{SpacePart, SpaceUsage},
};
use std::sync::Arc;
/// This database's transaction log, as a space.
pub(crate) fn log_name(database: &str) -> String {
    culprit_core::t!("provider.mssql.space.log", database = database)
}

/// One of this database's filegroups, as a space.
pub(crate) fn filegroup_name(database: &str, filegroup: &str) -> String {
    culprit_core::t!("provider.mssql.space.filegroup", database = database, filegroup = filegroup)
}

/// tempdb's data files, shared by every database on the instance.
pub(crate) fn tempdb_name() -> String {
    culprit_core::t!("provider.mssql.space.tempdb")
}

pub(crate) fn tempdb_parts(parts: &[native::SpacePart]) -> Vec<SpacePart> {
    parts
        .iter()
        .filter_map(|part| {
            let key = match part.kind {
                native::SpacePartKind::Users => culprit_core::key!("provider.mssql.space.user_objects"),
                native::SpacePartKind::Internals => culprit_core::key!("provider.mssql.space.internal_objects"),
                native::SpacePartKind::Versions => culprit_core::key!("provider.mssql.version_store"),
            };
            part.bytes
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok())
                .map(|bytes| SpacePart { name: culprit_core::i18n::t(key, &[]), bytes: bytes as f64 })
        })
        .collect()
}
fn space(database: &str, fact: native::SpaceFact, source: &str) -> Option<SpaceUsage> {
    let name = match fact.kind {
        FileKind::Log => log_name(database),
        FileKind::Temp => tempdb_name(),
        _ => filegroup_name(database, fact.native_name.as_deref()?),
    };
    Some(SpaceUsage {
        origin: Some(culprit_core::telemetry::StoragePointRef { source: source.into(), key: fact.key.clone() }),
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
fn append_observations(observations: &mut Vec<Observation>, database: &str, facts: native::Facts, source: &str) {
    match facts {
        native::Facts::Spaces(facts) | native::Facts::Files { spaces: facts, .. } => {
            observations.extend(
                facts.into_iter().filter_map(|fact| space(database, fact, source)).map(Observation::from_space),
            );
        }
        native::Facts::Sequences(sequences) => {
            observations.extend(sequences.into_iter().map(|fact| Observation::from_sequence(fact.capacity)))
        }
        // Editable status/history rows are retained independently in the typed suspect-pages read.
        // They are neither cumulative failure events nor evidence of current physical corruption.
        native::Facts::SuspectPages(_) => {}
    }
}
pub(crate) struct ScanOperations {
    pub observations: Vec<Observation>,
    pub suspect_pages: Option<culprit_mssql_knowledge::suspect_pages::SuspectPagesRead>,
    pub coverage: Coverage,
}

pub(crate) async fn collect(
    pool: Arc<Pool>,
    probe: &Probe,
    target: culprit_core::telemetry::CollectionTarget,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> ScanOperations {
    let budget = culprit_core::telemetry::CollectionBudget {
        page_bytes: 8 * 1024 * 1024,
        total_timeout_ms: 120_000,
        ..Default::default()
    };
    let mut reader = ReadSession::new(pool, budget);
    collect_with(&mut reader, probe, target, server, identity).await
}
async fn collect_with<R: crate::read::NativeRead>(
    reader: &mut R,
    probe: &Probe,
    target: culprit_core::telemetry::CollectionTarget,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> ScanOperations {
    use culprit_core::telemetry::*;
    let version = culprit_mssql_knowledge::SqlServerVersion {
        edition: u32::try_from(probe.engine_edition).unwrap_or_default(),
        major: probe.major,
    };
    let started = std::time::SystemTime::now();
    let mut coverage = Coverage::default();
    let mut observations = Vec::new();
    let mut suspect_pages = None;
    let mut staged = Vec::new();
    let mut stopped: Option<culprit_core::Error> = None;
    for kind in native::Kind::SCAN {
        if kind == native::Kind::SuspectPages
            && !culprit_mssql_knowledge::suspect_pages::READ
                .available_on(version, culprit_mssql_knowledge::declared_read::ReadRoute::Scan)
        {
            coverage
                .not_applicable(kind.source(), culprit_core::message!("provider.mssql.suspect_pages.not_applicable"));
            continue;
        }
        let result = match &stopped {
            Some(error) => Err(error.clone()),
            None => read_kind(reader, kind, &server.database).await,
        };
        if let Err(error) = &result
            && crate::read::stops_remaining_reads(error)
        {
            stopped = Some(error.clone());
        }
        staged.push((kind, result));
    }
    let shutdown = culprit_protocol::SettledSession::settle_session(&mut crate::read::ReadSettlement(reader)).await;
    let mut points = Vec::new();
    let mut sources = Vec::new();
    for (kind, result) in staged {
        let mut result = culprit_protocol::confirm_shutdown(shutdown, result).map_err(|error| {
            if error.code == culprit_core::ErrorCode::PermissionDenied {
                error.with_hint(probe.grant_hint())
            } else {
                error
            }
        });
        if kind == native::Kind::SuspectPages {
            let settled = settled_suspect_pages(&target, &result, started, shutdown).and_then(|read| {
                culprit_mssql_knowledge::suspect_pages::validate_scan_read(server, identity, &read)?;
                Ok(read)
            });
            match settled {
                Ok(read) => suspect_pages = Some(read),
                Err(error) => result = Err(error),
            }
        }
        if StorageRead::recognizes(kind.source().name) {
            sources.push(match &result {
                Ok((facts, _)) => StateSourceCoverage::collected(kind.source().name.into(), facts.len() as u32),
                Err(error) => StateSourceCoverage::unavailable(
                    kind.source().name.into(),
                    error.code,
                    Some(CollectionStop::from_error(error)),
                ),
            });
        }
        if let Some((facts, originals)) = coverage.read(kind.source(), result) {
            coverage.completed(kind.source(), facts.len());
            points.extend(originals.into_iter().filter(|row| StorageRead::recognizes(&row.source)));
            append_observations(&mut observations, &server.database, facts, kind.source().name);
        }
    }
    let result = ObservationReadContext::collector(started, std::time::SystemTime::now()).and_then(|context| {
        let read = StorageRead {
            target,
            context,
            sources,
            observations: points,
            read_complete: shutdown == culprit_protocol::SourceShutdown::Quiescent,
        };
        read.is_valid().then_some(read).ok_or_else(|| CollectionStop::InvalidPage.error())
    });
    match result {
        Ok(read) => observations.push(Observation::new(
            crate::sources::FILE_CAPACITY.name,
            MeasurementScope::Database,
            ObservationBody::Engine(culprit_core::facts::MssqlFact::Storage(Box::new(read)).into()),
        )),
        Err(error) => {
            coverage.source_failed(&crate::sources::FILE_CAPACITY, &error);
        }
    }
    ScanOperations { observations, suspect_pages, coverage }
}
async fn read_kind<R: crate::read::NativeRead>(
    reader: &mut R,
    kind: native::Kind,
    database: &str,
) -> culprit_core::Result<(native::Facts, Vec<culprit_core::Observation>)> {
    use culprit_core::telemetry::*;
    let facts = native::read(reader, kind, 10_000).await?;
    if let native::Facts::SuspectPages(point) = &facts
        && point.row.database != database
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let observations = facts.clone().observations(kind)?;
    if observations.iter().any(|row| match &row.body {
        culprit_core::ObservationBody::OperationalSpace(point) => {
            point.database.as_deref().is_some_and(|name| name != database)
        }
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlDatabaseFile(point),
        )) => point.database != database,
        _ => false,
    }) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok((facts, observations))
}

#[cfg(test)]
pub(crate) mod tests;

// Source failure remains independent of the other operation families; native positive clocks come from the row.
fn settled_suspect_pages(
    target: &culprit_core::telemetry::CollectionTarget,
    result: &culprit_core::Result<(native::Facts, Vec<culprit_core::Observation>)>,
    started: std::time::SystemTime,
    shutdown: culprit_protocol::SourceShutdown,
) -> culprit_core::Result<culprit_mssql_knowledge::suspect_pages::SuspectPagesRead> {
    use culprit_core::facts::mssql::read_contract;
    use culprit_core::telemetry::*;
    use culprit_model::UtcInstant;
    use culprit_mssql_knowledge::suspect_pages::{READ, SuspectPagesScope};
    use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame};

    let (source, rows, observed_from, observed_until, database_writable) = match result {
        Ok((native::Facts::SuspectPages(point), _)) => (
            StateSourceCoverage::collected(READ.source.name.into(), 1),
            vec![point.clone()],
            point.observed_at.clone(),
            point.observed_at.clone(),
            point.row.database_writable,
        ),
        Err(error) => {
            let context = ObservationReadContext::collector(started, std::time::SystemTime::now())?;
            let (from, until) = context.bounds();
            (
                StateSourceCoverage::unavailable(
                    READ.source.name.into(),
                    error.code,
                    Some(CollectionStop::from_error(error)),
                ),
                Vec::new(),
                UtcInstant::parse(from)?,
                UtcInstant::parse(until)?,
                None,
            )
        }
        Ok(_) => return Err(crate::read::invalid_data()),
    };
    Ok(CapturedReadFields {
        description: CollectionDescriptionFields {
            target: read_contract::target(target)?,
            partition: culprit_protocol::SourcePartition::Target,
            source: READ.source_id(),
            continuity: culprit_model::time::SourceContinuity::Unverified,
            observation: ObservationFrame::Snapshot {
                observed_from,
                observed_until,
                records: source.records,
                sources: vec![source.clone()],
            },
            scope: SuspectPagesScope::Scan { database_writable },
        },
        rows,
        read_complete: shutdown == culprit_protocol::SourceShutdown::Quiescent
            && result.as_ref().err().is_none_or(|error| !crate::read::stops_remaining_reads(error)),
    })
}
