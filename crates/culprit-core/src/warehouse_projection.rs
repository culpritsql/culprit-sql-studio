//! Built-in native projections for archive replay. This adapter cannot open a reader.

use crate::telemetry::NativeDataset;
use crate::{
    IncidentReadReport, WarehouseWindowReport, WindowSchemaCatalog,
    telemetry::{CollectionDescription, SnapshotDataset, TelemetryCollection, TelemetryRecord},
};
use culprit_mssql::warehouse_replay::WarehouseDataset;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::WindowNativeClock;
use culprit_protocol::{OperationalWindowRead, WarehouseIncidentReplies, WarehouseProjection};

mod archive;
mod mssql;
mod mysql;
mod operational;
mod published;
mod telemetry;

pub type WarehouseIncidentTask<'a> =
    culprit_evidence::reader_contract::WarehouseIncidentTask<'a, crate::IncidentReadReport>;
pub type WarehouseResourcesTask<'a> =
    culprit_evidence::reader_contract::WarehouseResourcesTask<'a, crate::telemetry::TelemetryCollection>;
pub type WarehouseWindowTask<'a> =
    culprit_evidence::reader_contract::WarehouseWindowTask<'a, crate::WarehouseWindowReport>;
pub type WarehouseArtifactsTask<'a> =
    culprit_evidence::reader_contract::WarehouseArtifactsTask<'a, culprit_portable_roster::BuiltinPlan>;

pub struct BuiltinWarehouseReplies;

impl WarehouseIncidentReplies for BuiltinWarehouseReplies {
    type IncidentReport = IncidentReadReport;
    type WindowReport = WarehouseWindowReport;
    type Plan = Plan;
    type Collection = TelemetryCollection;
}

#[derive(Clone, Copy)]
pub struct BuiltinWarehouseProjection;

impl WarehouseProjection for BuiltinWarehouseProjection {
    type Source = CollectionDescription;
    type Row = TelemetryRecord;
    type Dataset = SnapshotDataset;
    type Schema = WindowSchemaCatalog;

    fn native_clock(&self, source: &Self::Source) -> WindowNativeClock {
        crate::window_native_clock(source)
    }

    fn operational_read(&self, dataset: Self::Dataset) -> Option<OperationalWindowRead> {
        match dataset {
            SnapshotDataset::Native(NativeDataset::Mssql(dataset)) => dataset.warehouse_operational_read(),
            SnapshotDataset::Native(NativeDataset::Mysql(dataset)) => dataset.warehouse_operational_read(),
            _ => None,
        }
    }

    fn spill_definitions(&self, dataset: Self::Dataset) -> bool {
        match dataset {
            SnapshotDataset::RetainedPlans => true,
            SnapshotDataset::Native(NativeDataset::Mssql(dataset)) => dataset.warehouse_spill_definitions(),
            _ => false,
        }
    }

    fn append_schema(&self, catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, record: &TelemetryRecord) {
        record.append_warehouse_schema(catalog, dataset);
    }
}
