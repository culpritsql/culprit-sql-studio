//! Project measured counters using their declared units and source.
use super::{StatementCounter, StatementCounterSample};
use crate::CollectionStop;
use culprit_model::{
    Counter, Error, Result,
    reports::statement_outcomes::StatementOutcomeCounts,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::StatementTemporaryWork,
};

impl StatementCounterSample {
    /// An observation may record both block I/O and table creation. Native names have no analytical meaning here.
    pub fn temporary_work(&self, source: &str) -> Result<Vec<StatementTemporaryWork>> {
        if !self.is_valid() || !StatementTemporaryWork::valid_source(source) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(RecordedTotals::read(&self.totals)?.temporary_work(source))
    }
}

/// A point can contribute to both families and still have independent outcomes.
/// Keep the validation pass independent of formatting and allocation of a report.
#[derive(Default)]
pub(super) struct RecordedTotals {
    blocks: BlockWork,
    tables: TableWork,
    errors: Option<Counter>,
    warnings: Option<Counter>,
}

impl RecordedTotals {
    pub(super) fn read(totals: &[StatementCounter]) -> Result<Self> {
        let mut captured = Self::default();
        for metric in totals {
            match metric.key {
                RuntimeMetricKey::Errors => captured.errors = Some(count(metric)?),
                RuntimeMetricKey::Warnings => captured.warnings = Some(count(metric)?),
                RuntimeMetricKey::TemporaryBlocksRead => {
                    captured.blocks.set_page_size(metric.unit)?;
                    captured.blocks.read = Some(count(metric)?);
                }
                RuntimeMetricKey::TemporaryBlocksWritten => {
                    captured.blocks.set_page_size(metric.unit)?;
                    captured.blocks.written = Some(count(metric)?);
                }
                RuntimeMetricKey::TemporaryReadTime => captured.blocks.read_ms = Some(milliseconds(metric)?),
                RuntimeMetricKey::TemporaryWriteTime => captured.blocks.write_ms = Some(milliseconds(metric)?),
                RuntimeMetricKey::TemporaryTables => captured.tables.created = Some(count(metric)?),
                RuntimeMetricKey::TemporaryDiskTables => captured.tables.disk = Some(count(metric)?),
                RuntimeMetricKey::SortMergePasses => captured.tables.passes = Some(count(metric)?),
                _ => {}
            }
        }
        Ok(captured)
    }

    pub(super) fn outcomes<Retries>(&self, retries: Option<Retries>) -> StatementOutcomeCounts<Retries> {
        StatementOutcomeCounts { errors: self.errors, warnings: self.warnings, retries }
    }

    pub(super) fn temporary_work(self, source: &str) -> Vec<StatementTemporaryWork> {
        let mut work = Vec::new();
        let blocks = self.blocks;
        if blocks.page_bytes.is_some() || blocks.read_ms.is_some() || blocks.write_ms.is_some() {
            work.push(StatementTemporaryWork::BlockIo {
                source: source.into(),
                bytes_per_block: blocks.page_bytes,
                read_blocks: blocks.read,
                written_blocks: blocks.written,
                read_time_ms: blocks.read_ms,
                write_time_ms: blocks.write_ms,
            });
        }
        let tables = self.tables;
        if tables.created.is_some() || tables.disk.is_some() || tables.passes.is_some() {
            work.push(StatementTemporaryWork::TableCreation {
                source: source.into(),
                created_tables: tables.created,
                disk_tables: tables.disk,
                sort_merge_passes: tables.passes,
            });
        }
        work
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
    Ok(*value)
}

fn milliseconds(metric: &StatementCounter) -> Result<f64> {
    let value = metric.total.exact_real().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    metric.unit.milliseconds(value).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
