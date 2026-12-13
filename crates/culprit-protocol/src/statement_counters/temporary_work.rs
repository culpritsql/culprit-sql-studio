//! Project measured counters using their declared units and source.
use super::{StatementCounter, StatementCounterSample};
use crate::CollectionStop;
use culprit_model::{
    Counter, Error, Result,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::StatementTemporaryWork,
};

impl StatementCounterSample {
    /// An observation may record both block I/O and table creation. Native names have no analytical meaning here.
    pub fn temporary_work(&self, source: &str) -> Result<Vec<StatementTemporaryWork>> {
        if !self.is_valid() || !StatementTemporaryWork::valid_source(source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let mut blocks = BlockWork::default();
        let mut tables = TableWork::default();
        for metric in &self.totals {
            match metric.key {
                RuntimeMetricKey::TemporaryBlocksRead => {
                    blocks.set_page_size(metric.unit)?;
                    blocks.read = Some(count(metric)?);
                }
                RuntimeMetricKey::TemporaryBlocksWritten => {
                    blocks.set_page_size(metric.unit)?;
                    blocks.written = Some(count(metric)?);
                }
                RuntimeMetricKey::TemporaryReadTime => blocks.read_ms = Some(milliseconds(metric)?),
                RuntimeMetricKey::TemporaryWriteTime => blocks.write_ms = Some(milliseconds(metric)?),
                RuntimeMetricKey::TemporaryTables => tables.created = Some(count(metric)?),
                RuntimeMetricKey::TemporaryDiskTables => tables.disk = Some(count(metric)?),
                RuntimeMetricKey::SortMergePasses => tables.passes = Some(count(metric)?),
                _ => {}
            }
        }
        let work = [
            StatementTemporaryWork::BlockIo {
                source: source.into(),
                bytes_per_block: blocks.page_bytes,
                read_blocks: blocks.read,
                written_blocks: blocks.written,
                read_time_ms: blocks.read_ms,
                write_time_ms: blocks.write_ms,
            },
            StatementTemporaryWork::TableCreation {
                source: source.into(),
                created_tables: tables.created,
                disk_tables: tables.disk,
                sort_merge_passes: tables.passes,
            },
        ];
        // Invalid evidence rejects the point, even when the other family is valid.
        // Only a valid family without any observed metric may be absent.
        if !work.iter().all(StatementTemporaryWork::is_valid) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(work.into_iter().filter(StatementTemporaryWork::has_measurements).collect())
    }
}

#[derive(Default)]
struct BlockWork {
    page_bytes: Option<u32>,
    read: Option<Counter>,
    written: Option<Counter>,
    read_ms: Option<f64>,
    write_ms: Option<f64>,
}
impl BlockWork {
    fn set_page_size(&mut self, unit: RuntimeMetricUnit) -> Result<()> {
        let RuntimeMetricUnit::Pages { bytes_per_page } = unit else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if self.page_bytes.is_some_and(|previous| previous != bytes_per_page) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.page_bytes = Some(bytes_per_page);
        Ok(())
    }
}

#[derive(Default)]
struct TableWork {
    created: Option<Counter>,
    disk: Option<Counter>,
    passes: Option<Counter>,
}

fn count(metric: &StatementCounter) -> Result<Counter> {
    let MeasurementValue::Integer(value) = &metric.total else { return Err(culprit_model::locate_error!(invalid())) };
    Counter::parse(value).map_err(|_| culprit_model::locate_error!(invalid()))
}

fn milliseconds(metric: &StatementCounter) -> Result<f64> {
    let value = match &metric.total {
        MeasurementValue::Integer(value) => {
            Counter::from_native_decimal(value).ok_or_else(|| culprit_model::locate_error!(invalid()))?.get() as f64
        }
        MeasurementValue::Real(value) => *value,
    };
    metric.unit.milliseconds(value).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
