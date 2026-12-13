//! Native operational reads and their application projection share facts, not rendered labels.
use crate::operations::reads as native;
use crate::operations::storage::{OperationalScan, SettledOperation};
use crate::probe::Probe;
use culprit_model::{Coverage, DatabaseIdentity, ServerInfo, StateSourceCoverage};
use culprit_protocol::{CollectionStop, ObservationReadContext};

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    probe: &Probe,
    target: culprit_protocol::CollectionTarget,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> OperationalScan {
    let budget = culprit_protocol::CollectionBudget { total_timeout_ms: 120_000, ..crate::scan::application_budget() };
    let mut reader = sessions.open(budget);
    collect_with(&mut reader, probe, target, server, identity).await
}
pub async fn collect_with<R: crate::session::SqlServerSession>(
    reader: &mut R,
    probe: &Probe,
    target: culprit_protocol::CollectionTarget,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> OperationalScan {
    let version = crate::SqlServerVersion {
        edition: u32::try_from(probe.engine_edition).unwrap_or_default(),
        major: probe.major,
    };
    let started = std::time::SystemTime::now();
    let mut coverage = Coverage::default();
    let mut suspect_pages = None;
    let mut staged = Vec::new();
    let mut stopped: Option<culprit_model::Error> = None;
    for kind in native::Kind::SCAN {
        if kind == native::Kind::SuspectPages
            && !crate::suspect_pages::READ.available_on(version, crate::declared_read::ReadRoute::Scan)
        {
            coverage
                .not_applicable(kind.source(), culprit_model::message!("provider.mssql.suspect_pages.not_applicable"));
            continue;
        }
        let result = match &stopped {
            Some(error) => Err(error.clone()),
            None => read_kind(reader, kind, &server.database).await,
        };
        if let Err(error) = &result
            && crate::session::stops_remaining_reads(error)
        {
            stopped = Some(error.clone());
        }
        staged.push((kind, result));
    }
    let shutdown = crate::session::settle(reader).await;
    let mut reads = Vec::with_capacity(staged.len());
    for (kind, result) in staged {
        let mut result = culprit_protocol::confirm_shutdown(shutdown, result).map_err(|error| {
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                error.with_hint(probe.grant_hint())
            } else {
                error
            }
        });
        if kind == native::Kind::SuspectPages {
            let settled = settled_suspect_pages(&target, &result, started, shutdown).and_then(|read| {
                crate::suspect_pages::validate_scan_read(server, identity, &read)?;
                Ok(read)
            });
            match settled {
                Ok(read) => suspect_pages = Some(read),
                Err(error) => result = Err(error),
            }
        }
        reads.push(SettledOperation { source: kind.source(), result });
    }
    OperationalScan {
        target,
        context: ObservationReadContext::collector(started, std::time::SystemTime::now()),
        read_complete: stopped.is_none() && shutdown == culprit_protocol::SourceShutdown::Quiescent,
        reads,
        suspect_pages,
        coverage,
    }
}
async fn read_kind<R: crate::session::SqlServerSession>(
    reader: &mut R,
    kind: native::Kind,
    database: &str,
) -> culprit_model::Result<native::Facts> {
    let facts = native::read(reader, kind, 10_000).await?;
    if !facts.matches_database(database) {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(facts)
}

// Source failure remains independent of the other operation families; native positive clocks come from the row.
fn settled_suspect_pages(
    target: &culprit_protocol::CollectionTarget,
    result: &culprit_model::Result<native::Facts>,
    started: std::time::SystemTime,
    shutdown: culprit_protocol::SourceShutdown,
) -> culprit_model::Result<crate::suspect_pages::SuspectPagesRead> {
    use crate::read_contract;
    use crate::suspect_pages::{READ, SuspectPagesScope};
    use culprit_model::UtcInstant;
    use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame};

    let (source, rows, observed_from, observed_until, database_writable) = match result {
        Ok(native::Facts::SuspectPages(point)) => (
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
        Ok(_) => return Err(crate::row::invalid_data()),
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
            && result.as_ref().err().is_none_or(|error| !crate::session::stops_remaining_reads(error)),
    })
}
