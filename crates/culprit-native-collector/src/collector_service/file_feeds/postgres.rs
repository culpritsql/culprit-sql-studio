//! PostgreSQL owns native framing, event projection and statement omission.
use super::{DecodedPage, SourceSpec};
use culprit_core::telemetry::SnapshotDataset;
use culprit_model::error::Result;
use culprit_model::plan::NativeLogLimits;
pub use culprit_postgres_portable::capture::PostgresLogFormat as Format;

pub(super) static SOURCE: SourceSpec = SourceSpec {
    engine: culprit_portable_roster::engine_ids::POSTGRES,
    kind: culprit_model::identity::SharedResourceKind::Instance,
    enabled: cfg!(feature = "postgres"),
    dataset: SnapshotDataset::NativeFailures,
    row_source: culprit_core::source_id::NATIVE_FAILURES,
};

pub(super) fn decode(
    format: Format,
    bytes: &[u8],
    eof: bool,
    limits: NativeLogLimits,
    epoch: &str,
) -> Result<DecodedPage> {
    let (records, bytes) = culprit_core::facts::postgres::decode_postgres_log_feed_page(
        format,
        bytes,
        eof,
        limits,
        epoch,
        SOURCE.row_source,
    )?;
    Ok(DecodedPage { records, bytes })
}
