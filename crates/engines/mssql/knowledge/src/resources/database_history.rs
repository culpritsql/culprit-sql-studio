//! SQL Server database resource history. Field scope, aggregation and period come from the native DMV.
use crate::{
    resources::readable_history::MssqlResourceReplicaRole,
    row::{NativeRow, invalid_data, optional_integer, optional_nonnegative_number, text},
};
use ResourceLimitBasis::{Absolute, DatabaseLimit, InstanceLimit, PoolLimit};
use ResourceStatistic::{Maximum, Mean, Point};
use ResourceUnit::{Cores, DatabaseTransactionUnits, Percent};
use culprit_model::{
    Result,
    resources::{DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
    time::canonical_time,
};
pub const SAMPLE_PERIOD_MS: u32 = 15_000;
use culprit_model::MeasurementScope::{Database, Server};

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Metric {
    Cpu,
    DataIo,
    LogWrite,
    Memory,
    Workers,
    Sessions,
    XtpStorage,
    InstanceCpu,
    InstanceMemory,
    DtuLimit,
    CpuLimit,
}

impl Metric {
    pub fn native_column(self) -> &'static str {
        FIELDS[self as usize].column
    }

    pub fn scope(self) -> culprit_model::MeasurementScope {
        FIELDS[self as usize].scope
    }
}

const METRIC_COUNT: usize = 11;

struct ResourceField {
    metric: Metric,
    column: &'static str,
    key: &'static str,
    scope: culprit_model::MeasurementScope,
    unit: ResourceUnit,
    statistic: ResourceStatistic,
    period_ms: Option<u32>,
    limit_basis: ResourceLimitBasis,
}
const FIELDS: [ResourceField; METRIC_COUNT] = [
    ResourceField {
        metric: Metric::Cpu,
        column: "avg_cpu_percent",
        key: "cpu",
        scope: Database,
        unit: Percent,
        statistic: Mean,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::DataIo,
        column: "avg_data_io_percent",
        key: "data-io",
        scope: Database,
        unit: Percent,
        statistic: Mean,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::LogWrite,
        column: "avg_log_write_percent",
        key: "log-write",
        scope: Database,
        unit: Percent,
        statistic: Mean,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::Memory,
        column: "avg_memory_usage_percent",
        key: "memory",
        scope: Database,
        unit: Percent,
        statistic: Mean,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::Workers,
        column: "max_worker_percent",
        key: "workers",
        scope: Database,
        unit: Percent,
        statistic: Maximum,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::Sessions,
        column: "max_session_percent",
        key: "sessions",
        scope: Database,
        unit: Percent,
        statistic: Maximum,
        period_ms: Some(SAMPLE_PERIOD_MS),
        limit_basis: DatabaseLimit,
    },
    ResourceField {
        metric: Metric::XtpStorage,
        column: "xtp_storage_percent",
        key: "xtp-storage",
        scope: Database,
        unit: Percent,
        statistic: Point,
        period_ms: None,
        limit_basis: PoolLimit,
    },
    ResourceField {
        metric: Metric::InstanceCpu,
        column: "avg_instance_cpu_percent",
        key: "cpu",
        scope: Server,
        unit: Percent,
        statistic: Mean,
        period_ms: Some(60_000),
        limit_basis: InstanceLimit,
    },
    ResourceField {
        metric: Metric::InstanceMemory,
        column: "avg_instance_memory_percent",
        key: "memory",
        scope: Server,
        unit: Percent,
        statistic: Mean,
        period_ms: None,
        limit_basis: InstanceLimit,
    },
    ResourceField {
        metric: Metric::DtuLimit,
        column: "dtu_limit",
        key: "dtu-limit",
        scope: Database,
        unit: DatabaseTransactionUnits,
        statistic: Point,
        period_ms: None,
        limit_basis: Absolute,
    },
    ResourceField {
        metric: Metric::CpuLimit,
        column: "cpu_limit",
        key: "cpu-limit",
        scope: Database,
        unit: Cores,
        statistic: Point,
        period_ms: None,
        limit_basis: Absolute,
    },
];

#[derive(Clone)]
pub struct Sample {
    pub at: String,
    pub replica_role: Option<MssqlResourceReplicaRole>,
    pub data_io_accounting: DataIoAccounting,
    values: [Option<f64>; METRIC_COUNT],
}
impl Sample {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        Self::decode_values(row, crate::platform::NativeDeployment::decode(row)?.data_io_accounting())
    }
    /// Admission intentionally acquires utilization only. A profile was not requested and remains unknown;
    /// malformed or absent profile fields in a profiled history read still fail in the native decoder.
    pub fn decode_utilization(row: &NativeRow) -> Result<Self> {
        let sample = Self::decode_values(row, DataIoAccounting::Unknown)?;
        // Preserve admission's existing required native role field. Interactive history can retain an unknown
        // role as a partial fact; that does not turn a malformed admission observation into available pressure.
        sample.replica_role.ok_or_else(invalid_data)?;
        Ok(sample)
    }
    fn decode_values(row: &NativeRow, data_io_accounting: DataIoAccounting) -> Result<Self> {
        let mut values = [None; METRIC_COUNT];
        for field in &FIELDS {
            values[field.metric as usize] = optional_nonnegative_number(row, field.column)?;
        }
        Ok(Self {
            at: canonical_time(&text(row, "sample_at")?)?,
            replica_role: optional_integer(row, "replica_role")?
                .map(|code| MssqlResourceReplicaRole::from_native_code(code).ok_or_else(invalid_data))
                .transpose()?,
            data_io_accounting,
            values,
        })
    }
    pub fn value(&self, metric: Metric) -> Option<f64> {
        self.values[metric as usize]
    }
    pub fn metrics(&self) -> Vec<ResourceMetricSample> {
        FIELDS
            .iter()
            .map(|field| ResourceMetricSample {
                key: field.key.into(),
                scope: field.scope,
                unit: field.unit,
                statistic: field.statistic,
                period_ms: field.period_ms,
                limit_basis: field.limit_basis,
                value: self.value(field.metric),
            })
            .collect()
    }
}
pub fn columns() -> String {
    std::iter::once("replica_role").chain(FIELDS.iter().map(|field| field.column)).collect::<Vec<_>>().join(",")
}
pub const PROFILE_COLUMNS: &str = ",CAST(SERVERPROPERTY('EngineEdition') AS int) AS engine_edition,\n CAST(DATABASEPROPERTYEX(DB_NAME(),'Edition') AS nvarchar(128)) AS database_edition,\n CAST(DATABASEPROPERTYEX(DB_NAME(),'ReplicaID') AS nvarchar(128)) AS replica_id";
