//! Source-free read-only warehouse and recovery evidence composition.
//! Contains zero database drivers, zero collector schedulers, zero SSH, zero OS keychain, and zero write features.
pub mod evidence;
pub mod profiles;

pub use culprit_read::{
    recovery_config,
    warehouse_fleet::{WarehouseFleetReader, WarehouseFleetTask},
    warehouse_incidents::{
        WarehouseArtifactsTask, WarehouseIncidentReader, WarehouseIncidentTask, WarehouseResourcesTask,
        WarehouseWindowTask,
    },
};
pub use profiles::{ConfiguredCredentials, CredentialProfile};
