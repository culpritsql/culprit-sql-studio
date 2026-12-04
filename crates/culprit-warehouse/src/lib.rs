//! Source-free read-only warehouse and recovery evidence composition.
//! Contains zero database drivers, zero collector schedulers, zero SSH, zero OS keychain, and zero write features.
pub mod evidence;
pub mod profiles;

pub use culprit_admission::recovery_config;
pub use culprit_evidence::reader_contract::{
    FleetReadFailure, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
};

/// The archive service uses Core's concrete native payloads in the protocol's reader envelopes.
pub struct BuiltinWarehouseReplies;

impl culprit_evidence::reader_contract::WarehouseIncidentReplies for BuiltinWarehouseReplies {
    type IncidentReport = culprit_core::IncidentReadReport;
    type WindowReport = culprit_core::WarehouseWindowReport;
    type Plan = culprit_core::Plan;
    type Collection = culprit_core::telemetry::TelemetryCollection;
}

pub type WarehouseIncidentTask<'a> =
    culprit_evidence::reader_contract::WarehouseIncidentTask<'a, culprit_core::IncidentReadReport>;
pub type WarehouseResourcesTask<'a> =
    culprit_evidence::reader_contract::WarehouseResourcesTask<'a, culprit_core::telemetry::TelemetryCollection>;
pub type WarehouseWindowTask<'a> =
    culprit_evidence::reader_contract::WarehouseWindowTask<'a, culprit_core::WarehouseWindowReport>;
pub type WarehouseArtifactsTask<'a> = culprit_evidence::reader_contract::WarehouseArtifactsTask<'a, culprit_core::Plan>;

pub use profiles::{ConfiguredCredentials, CredentialProfile};
