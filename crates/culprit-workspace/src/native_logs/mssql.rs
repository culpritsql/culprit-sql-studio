//! Connection-free SQL Server Extended Events intake, delegating synthesis and timeline placement to knowledge via Core.

use super::*;
use culprit_core::facts::mssql::decode_imported_extended_events;
use culprit_model::plan::NativeLogLimits;

pub(super) fn decode(input: &[u8], limits: NativeLogLimits, artifact: &str) -> DecodedLog {
    from_decoded(decode_imported_extended_events(input, limits, artifact, false))
}

pub(super) fn decode_xel(input: &[u8], limits: NativeLogLimits, artifact: &str) -> DecodedLog {
    from_decoded(decode_imported_extended_events(input, limits, artifact, true))
}

fn from_decoded(decoded: culprit_core::facts::mssql::DecodedImportedMssqlEvents) -> DecodedLog {
    let native_events = decoded.has_events_payload.then_some(ImportedNativeEvents {
        timeline: decoded.timeline,
        unplaced_positions: decoded.unplaced_positions,
        deadlocks: decoded.deadlocks,
        locations: decoded.locations,
    });
    DecodedLog {
        observations: ImportedLogRows::Mssql(decoded.observations),
        issues: decoded.issues,
        stopped: decoded.stopped,
        records_examined: decoded.records_examined,
        non_failure_records: 0,
        native_events,
    }
}
