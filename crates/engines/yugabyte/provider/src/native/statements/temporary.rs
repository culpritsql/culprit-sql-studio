//! The same column-detected native projection feeds scan work and exact collected counter points.
//! Temporary blocks are local executor work, not DocDB reads, memory allocation or an elapsed-time component.
//! https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/query-tuning/pg-stat-statements/
use super::*;
use culprit_model::{Counter, workload::StatementTemporaryWork};

use culprit_yugabyte_knowledge::statements::{BLOCK_BYTES, READ_BLOCKS, READ_TIME, WRITE_TIME, WRITTEN_BLOCKS};

fn read_work(row: &Row) -> Result<StatementTemporaryWork> {
    let block_bytes = row
        .unsigned_text(BLOCK_BYTES)?
        .map(|bytes| bytes.parse::<u32>().ok().filter(|bytes| *bytes > 0).ok_or_else(invalid))
        .transpose()?;
    let work = StatementTemporaryWork::BlockIo {
        source: SOURCE.into(),
        bytes_per_block: block_bytes,
        read_blocks: row.unsigned_text(READ_BLOCKS)?.as_deref().map(Counter::parse).transpose()?,
        written_blocks: row.unsigned_text(WRITTEN_BLOCKS)?.as_deref().map(Counter::parse).transpose()?,
        read_time_ms: milliseconds(row, READ_TIME)?,
        write_time_ms: milliseconds(row, WRITE_TIME)?,
    };
    if work.is_valid() { Ok(work) } else { Err(invalid()) }
}

pub(crate) fn temporary_work(row: &Row) -> Result<Option<StatementTemporaryWork>> {
    let work = read_work(row)?;
    Ok(work.has_measurements().then_some(work))
}

pub(super) fn counters(row: &Row) -> Result<Vec<StatementCounter>> {
    let StatementTemporaryWork::BlockIo {
        bytes_per_block,
        read_blocks,
        written_blocks,
        read_time_ms,
        write_time_ms,
        ..
    } = read_work(row)?
    else {
        return Err(invalid());
    };
    let mut counters = Vec::new();
    for (key, value) in [
        (RuntimeMetricKey::TemporaryBlocksRead, read_blocks),
        (RuntimeMetricKey::TemporaryBlocksWritten, written_blocks),
    ] {
        if let Some(value) = value {
            counters.push(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Pages { bytes_per_page: bytes_per_block.ok_or_else(invalid)? },
                total: MeasurementValue::Integer(value.into()),
            });
        }
    }
    for (key, value) in
        [(RuntimeMetricKey::TemporaryReadTime, read_time_ms), (RuntimeMetricKey::TemporaryWriteTime, write_time_ms)]
    {
        if let Some(value) = value {
            counters.push(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(value),
            });
        }
    }
    Ok(counters)
}

fn milliseconds(row: &Row, column: &str) -> Result<Option<f64>> {
    match row.value(column).ok_or_else(invalid)? {
        Some(value) => {
            value.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0).map(Some).ok_or_else(invalid)
        }
        None => Ok(None),
    }
}
