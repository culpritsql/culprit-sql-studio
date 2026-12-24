//! Azure SQL elastic pool history values keep their native measurement population.
use crate::row::{NativeRow, invalid_data, optional_nonnegative_number, text};
use NativeValue::{Cores, DtuPercent, Megabytes, Percent};
use ResourceLimitBasis::{Absolute, InstanceLimit, PoolLimit};
use ResourceStatistic::{Maximum, Mean, Point};
use culprit_model::{
    MeasurementScope::{self, Pool, Server},
    Result,
    resources::{ResourceLimitBasis, ResourceMetricSample, ResourceStatistic, ResourceUnit},
    time::canonical_time,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PoolPricing {
    Vcore,
    Dtu,
    Unknown,
}

impl PoolPricing {
    pub fn from_membership(row: &NativeRow) -> Result<Self> {
        Ok(match (optional_nonnegative_number(row, "cpu_limit")?, optional_nonnegative_number(row, "dtu_limit")?) {
            (Some(_), None) => Self::Vcore,
            (None, Some(_)) => Self::Dtu,
            _ => Self::Unknown,
        })
    }
}

pub struct PoolResourceSample {
    at: String,
    metrics: Vec<ResourceMetricSample>,
}

impl PoolResourceSample {
    pub fn decode(row: &NativeRow, pricing: PoolPricing) -> Result<Self> {
        let metrics = FIELDS
            .iter()
            .map(|field| {
                let value = field.native.read(row, field.column, pricing)?;
                Ok(ResourceMetricSample {
                    key: field.key.into(),
                    scope: field.scope,
                    unit: field.native.unit(),
                    statistic: field.statistic,
                    period_ms: None,
                    limit_basis: field.limit,
                    value,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Pool statistics do not expose a pool deployment profile. Its member's Edition cannot establish the pool's
        // accounting basis, including heterogeneous/unknown membership. Preserve the measured percentage as such.
        let at = canonical_time(&text(row, "sample_at")?)?;
        if !metrics.iter().all(ResourceMetricSample::is_valid) {
            return Err(invalid_data());
        }
        Ok(Self { at, metrics })
    }

    /// A native column selects only the metric declared for this pool, independent of the member's database.
    pub fn metric_for_column(&self, column: &str) -> Option<&ResourceMetricSample> {
        let position = FIELDS.iter().position(|field| field.column == column)?;
        Some(&self.metrics[position])
    }

    pub fn at(&self) -> &str {
        &self.at
    }

    pub fn metrics(&self) -> &[ResourceMetricSample] {
        &self.metrics
    }

    pub fn into_parts(self) -> (String, Vec<ResourceMetricSample>) {
        (self.at, self.metrics)
    }
}

const BYTES_PER_SQL_MEGABYTE: f64 = 1024.0 * 1024.0;

#[derive(Clone, Copy)]
enum NativeValue {
    Percent,
    Cores,
    Megabytes,
    DtuPercent,
}
impl NativeValue {
    fn unit(self) -> ResourceUnit {
        match self {
            Self::Percent | Self::DtuPercent => ResourceUnit::Percent,
            Self::Cores => ResourceUnit::Cores,
            Self::Megabytes => ResourceUnit::Bytes,
        }
    }
    fn read(self, row: &NativeRow, column: &str, pricing: PoolPricing) -> Result<Option<f64>> {
        let value = optional_nonnegative_number(row, column)?;
        Ok(match self {
            Self::DtuPercent if pricing != PoolPricing::Dtu => None,
            Self::Megabytes => value.map(|value| value * BYTES_PER_SQL_MEGABYTE),
            _ => value,
        })
    }
}
pub fn columns() -> String {
    FIELDS.iter().map(|field| field.column).collect::<Vec<_>>().join(",")
}

struct Field {
    column: &'static str,
    key: &'static str,
    scope: MeasurementScope,
    native: NativeValue,
    statistic: ResourceStatistic,
    limit: ResourceLimitBasis,
}

const FIELDS: &[Field] = &[
    Field { column: "avg_cpu_percent", key: "cpu", scope: Pool, native: Percent, statistic: Mean, limit: PoolLimit },
    Field {
        column: "avg_data_io_percent",
        key: "data_io",
        scope: Pool,
        native: Percent,
        statistic: Mean,
        limit: PoolLimit,
    },
    Field {
        column: "avg_log_write_percent",
        key: "log_write",
        scope: Pool,
        native: Percent,
        statistic: Mean,
        limit: PoolLimit,
    },
    Field {
        column: "max_worker_percent",
        key: "workers",
        scope: Pool,
        native: Percent,
        statistic: Maximum,
        limit: PoolLimit,
    },
    Field {
        column: "max_session_percent",
        key: "sessions",
        scope: Pool,
        native: Percent,
        statistic: Maximum,
        limit: PoolLimit,
    },
    Field {
        column: "avg_instance_memory_percent",
        key: "instance_memory",
        scope: Server,
        native: Percent,
        statistic: Mean,
        limit: InstanceLimit,
    },
    Field {
        column: "avg_instance_cpu_percent",
        key: "instance_cpu",
        scope: Server,
        native: Percent,
        statistic: Mean,
        limit: InstanceLimit,
    },
    Field {
        column: "avg_edtu_percent",
        key: "edtu",
        scope: Pool,
        native: DtuPercent,
        statistic: Mean,
        limit: PoolLimit,
    },
    Field {
        column: "instance_vcores",
        key: "instance_vcores",
        scope: Server,
        native: Cores,
        statistic: Point,
        limit: Absolute,
    },
    Field {
        column: "used_storage_mb",
        key: "used_storage",
        scope: Pool,
        native: Megabytes,
        statistic: Point,
        limit: Absolute,
    },
    Field {
        column: "allocated_storage_mb",
        key: "allocated_storage",
        scope: Pool,
        native: Megabytes,
        statistic: Point,
        limit: Absolute,
    },
    Field {
        column: "storage_limit_mb",
        key: "storage_limit",
        scope: Pool,
        native: Megabytes,
        statistic: Point,
        limit: Absolute,
    },
    Field {
        column: "used_storage_percent",
        key: "used_storage_percent",
        scope: Pool,
        native: Percent,
        statistic: Point,
        limit: PoolLimit,
    },
    Field {
        column: "allocated_storage_percent",
        key: "allocated_storage_percent",
        scope: Pool,
        native: Percent,
        statistic: Point,
        limit: PoolLimit,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn pool_history_preserves_zero_unknown_and_the_native_pricing_population() {
        let at = ("sample_at", Val::Text("2026-03-20T12:00:00Z".into()));
        let values = FIELDS.iter().map(|field| {
            let value = match field.column {
                "avg_cpu_percent" => Val::Float(0.0),
                "avg_edtu_percent" => Val::Float(25.0),
                _ => Val::Null,
            };
            (field.column, value)
        });
        let row = NativeRow::new(std::iter::once(at).chain(values));
        let sample = PoolResourceSample::decode(&row, PoolPricing::Unknown).unwrap();
        assert_eq!(sample.metric_for_column("avg_cpu_percent").unwrap().value, Some(0.0));
        assert_eq!(sample.metric_for_column("max_session_percent").and_then(|metric| metric.value), None);
        assert_eq!(sample.metric_for_column("avg_edtu_percent").and_then(|metric| metric.value), None);
        let dtu = PoolResourceSample::decode(&row, PoolPricing::Dtu).unwrap();
        assert_eq!(dtu.metric_for_column("avg_edtu_percent").unwrap().value, Some(25.0));
        assert_eq!(dtu.at, sample.at);
    }
}
