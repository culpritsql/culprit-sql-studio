//! Read-only warehouse contracts for fleet and single-resource archive queries.

pub mod archive;
mod warehouse_fleet;
mod warehouse_incidents;

pub use warehouse_fleet::{FleetReadFailure, FleetRequestTask, WarehouseFleetReader, WarehouseFleetTask};
pub use warehouse_incidents::{
    IncidentTime, WarehouseArtifactsTask, WarehouseIncidentReader, WarehouseIncidentReplies, WarehouseIncidentTask,
    WarehouseResourcesTask, WarehouseWindowTask,
};
