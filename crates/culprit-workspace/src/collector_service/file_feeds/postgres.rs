//! PostgreSQL owns native framing, event projection and statement omission.
#[cfg(feature = "postgres")]
use super::TelemetryRecord;
use super::{DecodedPage, SourceSpec, invalid};
use culprit_core::telemetry::SnapshotDataset;
use culprit_model::error::Result;
#[cfg(feature = "postgres")]
use culprit_model::error_detail::CollectionStop;
use culprit_model::plan::NativeLogLimits;
pub use culprit_postgres_portable::capture::PostgresLogFormat as Format;

pub(super) static SOURCE: SourceSpec = SourceSpec {
    engine: culprit_portable_roster::engine_ids::POSTGRES,
    kind: culprit_model::identity::SharedResourceKind::Instance,
    enabled: cfg!(feature = "postgres"),
    dataset: SnapshotDataset::NativeFailures,
    row_source: culprit_core::source_id::NATIVE_FAILURES,
};

#[cfg(feature = "postgres")]
pub(super) fn decode(
    format: Format,
    bytes: &[u8],
    eof: bool,
    limits: NativeLogLimits,
    epoch: &str,
) -> Result<DecodedPage> {
    use culprit_core::{
        Observation, ObservationBody,
        facts::{EngineFact, PostgresFact},
    };
    use culprit_postgres_provider::structured_logs;
    let started = chrono::DateTime::parse_from_rfc3339(epoch).map_err(|_| invalid())?;
    let parse = |limits| {
        if eof {
            match structured_logs::parse_sealed_page(bytes, format, limits) {
                Err(culprit_model::plan::NativeLogProblem::InvalidUtf8) => {
                    structured_logs::parse_prefix(bytes, format, limits)
                }
                page => page,
            }
        } else {
            structured_logs::parse_prefix(bytes, format, limits)
        }
        .map_err(|_| CollectionStop::InvalidPage.error())
    };
    let page = parse(limits)?;
    let mut first_issue = page.batch.issues.first().map(|issue| issue.position);
    let mut records = Vec::new();
    for row in page.batch.records {
        if first_issue.is_some_and(|position| row.position >= position) {
            break;
        }
        let position = row.position;
        let Ok(row) = row.into_feed_observation() else {
            first_issue = Some(position);
            break;
        };
        // Native log clocks may truncate fractional seconds. Only an earlier whole second contradicts
        // the rotation producer's generation witness.
        if let Some(at) = &row.timestamp_utc
            && chrono::DateTime::parse_from_rfc3339(at).map_err(|_| invalid())?.timestamp() < started.timestamp()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let key = row.key()?;
        records.push(TelemetryRecord::Operational(Observation::sample(
            SOURCE.row_source,
            key,
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::PostgresLog(Box::new(row)))),
        )));
    }
    let bytes = match first_issue {
        Some(0) => return Err(invalid()),
        Some(position) => parse(NativeLogLimits { records: position as usize, ..limits })?.consumed_bytes,
        None if page.consumed_bytes == 0 && page.batch.stopped.is_some() => return Err(invalid()),
        None => page.consumed_bytes,
    };
    Ok(DecodedPage { records, bytes })
}

#[cfg(not(feature = "postgres"))]
pub(super) fn decode(_: Format, _: &[u8], _: bool, _: NativeLogLimits, _: &str) -> Result<DecodedPage> {
    Err(invalid())
}
