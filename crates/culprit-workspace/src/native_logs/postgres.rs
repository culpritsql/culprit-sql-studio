//! Connection-free PostgreSQL structured log intake, delegating framing and decoding to knowledge via Core.

use super::*;
use culprit_core::facts::postgres::{PostgresLogFormat, decode_offline_postgres_logs};

pub(super) fn decode(input: &[u8], format: NativeLogFormat, limits: NativeLogLimits, complete: bool) -> DecodedLog {
    let format = match format {
        NativeLogFormat::PostgresJson => PostgresLogFormat::Json,
        NativeLogFormat::PostgresCsv13 => PostgresLogFormat::Csv13,
        NativeLogFormat::PostgresCsv => PostgresLogFormat::Csv,
        NativeLogFormat::MssqlExtendedEventsXml | NativeLogFormat::MssqlExtendedEventsXel => {
            unreachable!("closed MSSQL Extended Events dispatch")
        }
    };
    let batch = decode_offline_postgres_logs(input, format, limits, complete);
    DecodedLog {
        observations: ImportedLogRows::Postgres(batch.observations),
        issues: batch.issues,
        stopped: batch.stopped,
        records_examined: batch.records_examined,
        non_failure_records: batch.non_failure_records,
        native_events: None,
    }
}
