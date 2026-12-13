//! Versioned provider extensions preserve native facts; large details have explicit recovery references.
use super::*;

mod publication;
mod readback;

columns! {
    Operational {
        native_source => "NativeSource": required String,
        measurement_scope => "MeasurementScope": required String,
        fact_kind => "FactKind": required String,
        fact_key => "FactKey": required String,
        observation_envelope => "ObservationEnvelope": optional JsonContainer,
        detail_state => "DetailState": required String,
        detail_sha256 => "DetailSha256": required String,
        details => "Details": optional JsonContainer,
    }
}

columns! {
    NativeFact {
        native_source => "NativeSource": required String,
        fact_kind => "FactKind": required String,
        fact_key => "FactKey": required String,
        detail_state => "DetailState": required String,
        detail_sha256 => "DetailSha256": required String,
        details => "Details": optional JsonContainer,
    }
}

columns! {
    ObjectVersion {
        definition_version => "DefinitionVersion": required String,
    }
}

columns! {
    Deadlock {
        event_position => "EventPosition": required String,
        file_id => "FileId": required String,
        file_offset => "FileOffset": required ExactCounter,
        graph_ordinal => "GraphOrdinal": required Long,
        event_at => "EventAt": required Timestamp,
        pattern => "Pattern": required String,
        process_count => "ProcessCount": required Long,
        resource_count => "ResourceCount": required Long,
        victim_count => "VictimCount": required Long,
        detail_state => "DetailState": required String,
        detail_sha256 => "DetailSha256": required String,
        details => "Details": optional JsonContainer,
    }
}

pub fn operational(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritOperationalV1", common.iter().chain(Operational::FIELDS).copied())
}
pub fn replication(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritReplicationV1", common.iter().chain(NativeFact::FIELDS).copied())
}
pub fn tuning(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritTuningV1", common.iter().chain(NativeFact::FIELDS).copied())
}
pub fn objects(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new(
        "CulpritObjectsV1",
        common.iter().chain(NativeFact::FIELDS).chain(ObjectVersion::FIELDS).copied(),
    )
}
pub fn deadlocks(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritDeadlocksV1", common.iter().chain(Deadlock::FIELDS).copied())
}
