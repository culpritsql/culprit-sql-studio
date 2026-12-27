//! Closed runtime metric roster for native projection and decoding, including optional source layouts.
use super::layout::NativeLayout;
use crate::row::{NativeRow, RowError, invalid_data, optional_count, optional_nonnegative_number};
use culprit_model::runtime_measurement::{
    MeasurementValue, RuntimeMetric, RuntimeMetricKey as Key, RuntimeMetricUnit as Unit,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

#[derive(Clone, Copy)]
enum Availability {
    Always,
    LogBytes,
    Tempdb,
}
pub struct MetricFields {
    name: &'static str,
    key: Key,
    unit: Unit,
    availability: Availability,
    deviation: bool,
}
pub fn fields() -> [MetricFields; 12] {
    let pages = Unit::Pages {
        bytes_per_page: culprit_mssql_portable::reports::page_reads::PageServerReadStatistics::BYTES_PER_PAGE,
    };
    [
        MetricFields {
            name: "duration",
            key: Key::Duration,
            unit: Unit::Microseconds,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "cpu_time",
            key: Key::CpuTime,
            unit: Unit::Microseconds,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "logical_io_reads",
            key: Key::LogicalReads,
            unit: pages,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "physical_io_reads",
            key: Key::PhysicalReads,
            unit: pages,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "logical_io_writes",
            key: Key::LogicalWrites,
            unit: pages,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "rowcount",
            key: Key::Rows,
            unit: Unit::Count,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "dop",
            key: Key::Parallelism,
            unit: Unit::Ratio,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "query_max_used_memory",
            key: Key::PeakMemory,
            unit: pages,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "clr_time",
            key: Key::Native("mssql.clr-time".into()),
            unit: Unit::Microseconds,
            availability: Availability::Always,
            deviation: true,
        },
        MetricFields {
            name: "log_bytes_used",
            key: Key::LogBytes,
            unit: Unit::Bytes,
            availability: Availability::LogBytes,
            deviation: true,
        },
        MetricFields {
            name: "tempdb_space_used",
            key: Key::TemporaryStorage,
            unit: pages,
            availability: Availability::Tempdb,
            deviation: true,
        },
        MetricFields {
            name: "num_physical_io_reads",
            key: Key::PhysicalReadOperations,
            unit: Unit::Count,
            availability: Availability::Always,
            deviation: false,
        },
    ]
}
impl MetricFields {
    fn supported(&self, layout: &NativeLayout) -> bool {
        match self.availability {
            Availability::Always => true,
            Availability::LogBytes => layout.log_bytes,
            Availability::Tempdb => layout.tempdb,
        }
    }
    pub fn columns(&self) -> impl Iterator<Item = (String, &'static str)> {
        [("avg", "float"), ("last", "bigint"), ("min", "bigint"), ("max", "bigint"), ("stdev", "float")]
            .into_iter()
            .filter(|(stat, _)| *stat != "stdev" || self.deviation)
            .map(|(stat, ty)| (format!("{stat}_{}", self.name), ty))
    }
    fn decode(self, row: &NativeRow) -> Result<RuntimeMetric, RowError> {
        let field = |stat| format!("{stat}_{}", self.name);
        let endpoint = |stat| optional_count(row, &field(stat)).map(|value| value.map(MeasurementValue::Integer));
        let metric = RuntimeMetric {
            key: self.key.clone(),
            unit: self.unit,
            average: optional_nonnegative_number(row, &field("avg"))?,
            last: endpoint("last")?,
            minimum: endpoint("min")?,
            maximum: endpoint("max")?,
            standard_deviation: if self.deviation { optional_nonnegative_number(row, &field("stdev"))? } else { None },
        };
        metric.is_valid().then_some(metric).ok_or_else(|| invalid_data().into())
    }
}

pub fn columns(layout: &NativeLayout) -> String {
    fields()
        .iter()
        .flat_map(|metric| {
            metric
                .columns()
                .map(|(field, ty)| {
                    if metric.supported(layout) {
                        format!("r.{field}")
                    } else {
                        format!("CAST(NULL AS {ty}) AS {field}")
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join(",")
}
pub(super) fn decode(row: &NativeRow) -> Result<Vec<RuntimeMetric>, RowError> {
    fields().into_iter().map(|metric| metric.decode(row)).collect()
}

#[cfg(test)]
mod tests;
