//! Source-free replay and presentation of authenticated warehouse captures.
//! Contains zero database drivers, zero collector schedulers, zero SSH, zero OS keychain, and zero write features.
pub mod evidence;

pub use culprit_evidence::reader_contract::{
    FleetReadFailure, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
};
pub use culprit_warehouse::recovery_config;

pub use culprit_core::warehouse_projection::BuiltinWarehouseReplies;

pub type WarehouseIncidentTask<'a> =
    culprit_evidence::reader_contract::WarehouseIncidentTask<'a, culprit_core::IncidentReadReport>;
pub type WarehouseResourcesTask<'a> =
    culprit_evidence::reader_contract::WarehouseResourcesTask<'a, culprit_core::telemetry::TelemetryCollection>;
pub type WarehouseWindowTask<'a> =
    culprit_evidence::reader_contract::WarehouseWindowTask<'a, culprit_core::WarehouseWindowReport>;
pub type WarehouseArtifactsTask<'a> = culprit_evidence::reader_contract::WarehouseArtifactsTask<'a, culprit_core::Plan>;

pub use culprit_warehouse::{ConfiguredCredentials, CredentialProfile};
