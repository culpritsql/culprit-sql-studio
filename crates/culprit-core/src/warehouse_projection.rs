//! Built-in native projections for archive replay. This adapter cannot open a reader.
use crate::{
    IncidentReadReport, Plan, WarehouseWindowReport, WindowNativeClock, WindowSchemaCatalog,
    telemetry::{CollectionDescription, SnapshotDataset, TelemetryCollection, TelemetryRecord},
};
use culprit_protocol::{OperationalWindowRead, WarehouseIncidentReplies, WarehouseProjection};

mod archive;
mod mssql;
mod mysql;
mod published;
pub mod replay;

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
            SnapshotDataset::Mssql(dataset) => dataset.warehouse_operational_read(),
            SnapshotDataset::Mysql(dataset) => dataset.warehouse_operational_read(),
            _ => None,
        }
    }

    fn spill_definitions(&self, dataset: Self::Dataset) -> bool {
        match dataset {
            SnapshotDataset::RetainedPlans => true,
            SnapshotDataset::Mssql(dataset) => dataset.warehouse_spill_definitions(),
            _ => false,
        }
    }

    fn append_schema(&self, catalog: &mut WindowSchemaCatalog, dataset: SnapshotDataset, record: &TelemetryRecord) {
        record.append_warehouse_schema(catalog, dataset);
    }
}
