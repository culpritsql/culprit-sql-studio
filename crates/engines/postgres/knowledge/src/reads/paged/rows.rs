//! The records of the statement counters. Many statements share one.
use super::native::{self, metadata::Metadata};
use crate::{family::statement_history::StatementRead, paged_capture::PageRow};
use culprit_check_kit::statement_changes::{CounterEpoch, StatementRecord};
use culprit_model::Result;
use culprit_protocol::text_query::Row;

pub(super) fn statements(
    read: &mut StatementRead,
    rows: &[Row],
    last: bool,
    meta: &Metadata,
    qualified: bool,
) -> Result<Vec<PageRow>> {
    let sample = |row| {
        let sample = native::statements::counters(row, meta)?;
        if qualified {
            native::statements::validate_guarded_sample(&sample, meta)?;
        }
        Ok(sample)
    };
    let epoch = rows.first().map(|row| native::statements::counter_epoch(row, meta)).transpose()?;
    let samples = rows.iter().map(sample).collect::<Result<_>>()?;
    let records = read.records(epoch.unwrap_or(CounterEpoch::UNKNOWN), samples, last)?;
    Ok(records
        .into_iter()
        .map(|record| match record {
            StatementRecord::Listed(block) => PageRow::StatementCounters(Box::new(block)),
            StatementRecord::All(all) => PageRow::StatementPopulation(all),
        })
        .collect())
}
