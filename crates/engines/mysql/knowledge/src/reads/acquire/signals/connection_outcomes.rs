//! Connection outcomes reuse one native status read and remain provisional until the shared reader settles.
use crate::scan::ConnectionStatusRead;
use crate::{reads::native, reads::session::QueryRead, reads::sources};
use culprit_model::{
    Coverage, Error, Result, SnapshotBaseFields, SourceFailure, StateSourceCoverage, coverage::same_source,
};
use culprit_protocol::{CollectionStop, CollectionTarget, ObservationReadContext, SourceShutdown};
use std::time::SystemTime;

pub struct Reading {
    point: ConnectionStatusRead,
    error: Option<Error>,
}

pub(super) async fn read(reader: &mut impl QueryRead, target: CollectionTarget) -> Result<Reading> {
    let from = SystemTime::now();
    let result = native::operational::connections::read(reader).await;
    let context = ObservationReadContext::collector(from, SystemTime::now())?;
    let (observations, source, error) = match result {
        Ok(rows) => {
            // This scan retains a selected variable family, not the full global-status source inventory.
            let source = StateSourceCoverage::observed(
                native::operational::Kind::Status.source().into(),
                rows.len() as u32,
                false,
            );
            (rows, source, None)
        }
        Err(error) => {
            let stopped = match error.detail {
                Some(culprit_model::ErrorDetail::CollectionStopped(stop)) => Some(stop),
                _ => None,
            };
            let source = StateSourceCoverage::unavailable(
                native::operational::Kind::Status.source().into(),
                SourceFailure::of(&error, native::operational::Kind::Status.rights()),
                stopped,
            );
            (vec![], source, Some(error))
        }
    };
    let point = ConnectionStatusRead { target, context, source, counters: observations };
    point.is_valid().then_some(Reading { point, error }).ok_or_else(native::invalid)
}

pub fn settle(reading: Result<Reading>, shutdown: SourceShutdown) -> (Option<ConnectionStatusRead>, Coverage) {
    let mut coverage = Coverage::default();
    let point = match reading {
        Ok(mut reading) => {
            if let Some(error) = &reading.error {
                coverage.source_failed(&sources::CONNECTIONS, error);
            }
            if shutdown == SourceShutdown::Unconfirmed {
                reading.point.counters.clear();
                // A prior native source failure keeps its own code. No provisional positive point survives.
                if reading.error.is_none() {
                    reading.point.source = StateSourceCoverage::unavailable(
                        native::operational::Kind::Status.source().into(),
                        CollectionStop::CancellationUnconfirmed.error().code,
                        Some(CollectionStop::CancellationUnconfirmed),
                    );
                }
            } else if reading.error.is_none() {
                coverage.completed(&sources::CONNECTIONS, reading.point.counters.len());
            }
            Some(reading.point)
        }
        Err(error) => {
            coverage.source_failed(&sources::CONNECTIONS, &error);
            None
        }
    };
    if shutdown == SourceShutdown::Unconfirmed {
        coverage.source_failed(&sources::CONNECTIONS, &CollectionStop::CancellationUnconfirmed.error());
    }
    (point, coverage)
}

pub(super) fn replace_coverage(base: &mut SnapshotBaseFields, coverage: Coverage) {
    // Replace the source's outcome when taking a new reading. Previous notes remain history.
    base.sources.retain(|source| !same_source(&source.source, sources::CONNECTIONS.name));
    crate::reads::acquire::collect::record_coverage(base, coverage);
}

#[cfg(test)]
mod tests;
