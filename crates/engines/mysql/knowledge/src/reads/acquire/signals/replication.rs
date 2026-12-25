//! Provisional scan projection of the same bounded SHOW rows used by retained collection.
use crate::reads::{Flavor, capture::recipes::rights::REPLICATION, native, session::QueryRead, sources};
use crate::scan::ChannelRead;
use culprit_model::{Coverage, Error, Result, SourceFailure, StateSourceCoverage};
use culprit_protocol::{CollectionStop, ObservationReadContext, SourceShutdown};
use std::time::SystemTime;

pub struct Reading {
    pub point: ChannelRead,
    pub error: Option<Error>,
}

pub(super) async fn read(reader: &mut impl QueryRead, flavor: Flavor, version: &str) -> Result<Reading> {
    let observed_from = SystemTime::now();
    let result = native::replication::read(reader, flavor, version).await;
    let context = ObservationReadContext::collector(observed_from, SystemTime::now())?;
    let (observations, coverage, error) = match result {
        Ok(observations) => {
            let coverage =
                StateSourceCoverage::collected(native::replication::SOURCE.into(), observations.len() as u32);
            (observations, coverage, None)
        }
        Err(error) => {
            let stopped = match error.detail {
                Some(culprit_model::ErrorDetail::CollectionStopped(stop)) => Some(stop),
                _ => Some(CollectionStop::SourceUnavailable),
            };
            let failure = SourceFailure::of(&error, REPLICATION);
            let coverage = StateSourceCoverage::unavailable(native::replication::SOURCE.into(), failure, stopped);
            (vec![], coverage, Some(error))
        }
    };
    let point = ChannelRead { context, source: coverage, channels: observations };
    point.is_valid().then_some(Reading { point, error }).ok_or_else(native::invalid)
}

pub fn settle(reading: Result<Reading>, shutdown: SourceShutdown) -> (Option<ChannelRead>, Coverage) {
    let mut coverage = Coverage::default();
    let point = match reading {
        Ok(mut reading) => {
            if let Some(error) = &reading.error {
                coverage.source_failed(&sources::REPLICATION, error);
            }
            if shutdown == SourceShutdown::Unconfirmed {
                reading.point.channels.clear();
                if reading.error.is_none() {
                    reading.point.source = StateSourceCoverage::unavailable(
                        native::replication::SOURCE.into(),
                        CollectionStop::CancellationUnconfirmed.error().code,
                        Some(CollectionStop::CancellationUnconfirmed),
                    );
                }
            } else if reading.error.is_none() {
                coverage.completed(&sources::REPLICATION, reading.point.channels.len());
            }
            Some(reading.point)
        }
        Err(error) => {
            coverage.source_failed(&sources::REPLICATION, &error);
            None
        }
    };
    if shutdown == SourceShutdown::Unconfirmed {
        coverage.source_failed(&sources::REPLICATION, &CollectionStop::CancellationUnconfirmed.error());
    }
    (point, coverage)
}

#[cfg(test)]
mod tests;
