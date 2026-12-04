//! Source-free read-only warehouse and recovery evidence composition.
//! Contains zero database drivers, zero collector schedulers, zero SSH, zero OS keychain, and zero write features.
pub mod evidence;
pub mod profiles;

pub use culprit_admission::recovery_config;
pub use culprit_evidence::reader_contract::{
    WarehouseArtifactsTask, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader, WarehouseIncidentTask,
    WarehouseResourcesTask, WarehouseWindowTask,
};
pub use profiles::{ConfiguredCredentials, CredentialProfile};
