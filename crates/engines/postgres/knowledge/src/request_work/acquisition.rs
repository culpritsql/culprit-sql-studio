//! Original readings from the bracketed backend, before attaching an investigation receipt.
use crate::{
    family::activity_point::BackendPoint, maintenance_progress::PostgresMaintenanceProgressObservation,
    request_work::copy::PostgresCopyWorkObservation,
};
use culprit_protocol::request_work::FocusedRequestRead;
pub struct ProgressRead {
    pub progress: PostgresProgressFrame,
    pub actor: Option<BackendPoint>,
    pub sql: Option<String>,
}
pub enum PostgresProgressFrame {
    Maintenance(FocusedRequestRead<PostgresMaintenanceProgressObservation>),
    CurrentWork(FocusedRequestRead<PostgresCopyWorkObservation>),
}

/// Native selected progress sources share the held backend, each with its own view and budget.
#[derive(Clone, Copy)]
pub enum FocusedProgress {
    Maintenance,
    CurrentWork,
}
pub const MAINTENANCE_SOURCE: &str = "postgres-maintenance-progress";
