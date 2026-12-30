//! A database or pool history row stays in its native population through the original read.
pub mod scope;

use super::{database_history, pool::history::PoolResourceSample, readable_history::MssqlResourceReplicaRole};
use culprit_model::resources::{DataIoAccounting, ResourceMetricSample};

/// Engine-owned measurement attribution before the host wraps the cross-engine replica role enum.
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceMeasurementFields {
    pub data_io_accounting: DataIoAccounting,
    pub at: String,
    /// Neither a pool row nor a database history row's role/reader ReplicaID binds the historical row to a member.
    pub replica_id: Option<String>,
    pub replica_role: Option<MssqlResourceReplicaRole>,
    pub metrics: Vec<ResourceMetricSample>,
}

impl database_history::Sample {
    pub fn measurement_fields(&self) -> ResourceMeasurementFields {
        ResourceMeasurementFields {
            data_io_accounting: self.data_io_accounting,
            at: self.at.clone(),
            replica_id: None,
            replica_role: self.replica_role,
            metrics: self.metrics(),
        }
    }
}

impl PoolResourceSample {
    fn into_measurement_fields(self) -> ResourceMeasurementFields {
        let (at, metrics) = self.into_parts();
        ResourceMeasurementFields {
            data_io_accounting: DataIoAccounting::Unknown,
            at,
            replica_id: None,
            replica_role: None,
            metrics,
        }
    }
}

pub enum ResourceHistorySample {
    Database(database_history::Sample),
    Pool(PoolResourceSample),
}

impl ResourceHistorySample {
    pub fn is_valid(&self) -> bool {
        use culprit_model::resources::valid_resource_measurement;
        match self {
            Self::Database(sample) => valid_resource_measurement(&sample.at, None, &sample.metrics()),
            Self::Pool(sample) => valid_resource_measurement(sample.at(), None, sample.metrics()),
        }
    }

    pub fn at(&self) -> &str {
        match self {
            Self::Database(sample) => &sample.at,
            Self::Pool(sample) => sample.at(),
        }
    }

    pub fn into_measurement_fields(self) -> ResourceMeasurementFields {
        match self {
            Self::Database(sample) => sample.measurement_fields(),
            Self::Pool(sample) => sample.into_measurement_fields(),
        }
    }
}

pub type ResourceHistoryPage = culprit_protocol::CollectionReadFields<ResourceHistorySample, String>;

pub struct ResourceHistoryHeader {
    pub target: culprit_protocol::CollectionTarget,
    pub partition: culprit_protocol::SourcePartition,
    pub inventory: ResourceHistoryInventory,
}

pub enum ResourceHistoryInventory {
    Database(culprit_protocol::SampleHistoryDescription),
    Readable(Box<super::readable_history::MssqlReadableResourceHistory>),
    Pool(culprit_protocol::SampleHistoryDescription),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::pool::history::PoolPricing;
    use crate::row::{NativeRow, Val};

    #[test]
    fn database_and_pool_history_samples_project_distinct_accounting_and_unattributed_replica_ids() {
        let db_row = NativeRow::new([
            ("sample_at", Val::Text("2026-03-20T12:00:00Z".into())),
            ("replica_role", Val::Int(0)),
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("GeneralPurpose".into())),
            ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
            ("avg_cpu_percent", Val::Float(12.5)),
            ("avg_data_io_percent", Val::Float(4.0)),
            ("avg_log_write_percent", Val::Null),
            ("avg_memory_usage_percent", Val::Null),
            ("max_worker_percent", Val::Null),
            ("max_session_percent", Val::Null),
            ("xtp_storage_percent", Val::Null),
            ("avg_instance_cpu_percent", Val::Null),
            ("avg_instance_memory_percent", Val::Null),
            ("dtu_limit", Val::Null),
            ("cpu_limit", Val::Null),
        ]);
        let db_sample = database_history::Sample::decode(&db_row).unwrap();
        let db_fields = ResourceHistorySample::Database(db_sample.clone()).into_measurement_fields();
        assert_eq!(db_fields.at, db_sample.at);
        assert_eq!(db_fields.data_io_accounting, db_sample.data_io_accounting);
        assert_eq!(db_fields.replica_id, None);
        assert_eq!(db_fields.replica_role, Some(MssqlResourceReplicaRole::Primary));
        assert_eq!(db_fields.metrics.len(), 11);

        let pool_columns = [
            "avg_cpu_percent",
            "avg_data_io_percent",
            "avg_log_write_percent",
            "max_worker_percent",
            "max_session_percent",
            "avg_instance_memory_percent",
            "avg_instance_cpu_percent",
            "avg_edtu_percent",
            "instance_vcores",
            "used_storage_mb",
            "allocated_storage_mb",
            "storage_limit_mb",
            "used_storage_percent",
            "allocated_storage_percent",
        ];
        let pool_row = NativeRow::new(
            std::iter::once(("sample_at", Val::Text("2026-03-20T12:00:00Z".into())))
                .chain(pool_columns.into_iter().map(|col| (col, Val::Null))),
        );
        let pool_sample = PoolResourceSample::decode(&pool_row, PoolPricing::Unknown).unwrap();
        let pool_fields = ResourceHistorySample::Pool(pool_sample).into_measurement_fields();
        assert_eq!(pool_fields.at, "2026-03-20T12:00:00.000000000Z");
        assert_eq!(pool_fields.data_io_accounting, DataIoAccounting::Unknown);
        assert_eq!(pool_fields.replica_id, None);
        assert_eq!(pool_fields.replica_role, None);
        assert_eq!(pool_fields.metrics.len(), pool_columns.len());
    }
}
