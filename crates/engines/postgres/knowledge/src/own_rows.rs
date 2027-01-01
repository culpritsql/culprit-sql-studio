//! Which rows a saved capture of PostgreSQL may hold.

use crate::{
    facts::{PostgresFact, facts_of_reads},
    reads::{PageRead, PostgresDataset, PostgresQuestion, Read},
    retention::cleanup::holder_database,
    transaction_metadata::TransactionActor,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionTarget, DatasetFields, SourcePartition,
    own_rows::{CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf, StoredRow},
};

impl<Observed, Focus, Actor, Original, Conflicts, Replay> FactOwner
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
{
    type Dataset = PostgresDataset;
    type Question = PostgresQuestion;
    const MEMBER_READS: Option<MemberReads<PostgresDataset>> = None;
}

/// Whether a capture of this dataset can hold a row of this read.
fn is_brought_by(
    read: Option<Read>,
    target: &CollectionTarget,
    partition: &SourcePartition,
    dataset: &DatasetFields<PostgresDataset>,
) -> bool {
    match read {
        Some(Read::Page(PageRead::Cleanup)) => holder_database(target, partition, dataset).is_some(),
        Some(Read::Page(page)) => page.dataset() == *dataset,
        // The row of a question or of a read with a capture of its own has rules elsewhere.
        _ => false,
    }
}

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source, Row> OwnRows<Source, Row>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Actor: TransactionActor,
    Source: RowSource<Row>,
    Row: StoredRow,
{
    /// Its sources have the names of the server's own views, which another engine may use too.
    fn reserves(_: &str) -> bool {
        false
    }

    /// The host's own rules for a read are enough.
    fn check_read(_: &Source, _: Option<&Self>) -> Result<()> {
        Ok(())
    }

    fn scope_holds(&self, source: &Source, row: RowView<'_, Self, Row>) -> Result<bool> {
        // Every fact is named, so a new scope doesn't compile without a rule for its rows.
        let metadata = match self {
            Self::TimescaleJobsScope { metadata } => metadata,
            // It marks what a read asked. The rows of its answer are judged as the answer to that question.
            Self::SourceQuestion(_) | Self::ReadableSecondaryRecoveryScope => return Ok(false),
            // Rows and parts of a scan, which no read records about itself.
            Self::SettingsRead(_)
            | Self::MultixactFreezeAge(_)
            | Self::TimescaleJobs { .. }
            | Self::LogFailures(_)
            | Self::RetentionRead(_)
            | Self::MaintenanceProgressRead(_)
            | Self::PostgresLog(_)
            | facts_of_reads!()
            | Self::BlockingMaintenanceProgress(_) => return Ok(false),
        };
        let point = row.own.filter(|_| row.row.is_valid()).and_then(Self::as_scheduler_point);
        Ok(point.zip(source.operational_header()).is_some_and(|(point, snapshot)| {
            metadata.accepts(&snapshot.observed_from, &snapshot.observed_until, row.row.sample().source.as_str(), point)
        }))
    }

    fn row_fits(source: &Source, rows: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        let (target, partition) = source.target_partition();
        Ok(match rows {
            RowsOf::Question(PostgresQuestion::TransactionMetadata, answer) => {
                let Some(Self::PostgresTransactionMetadata(point)) = row.own else { return Ok(RowFits::No) };
                let fits = |state| *target == answer.execution.target && point.matches_result(answer.execution, state);
                answer.single.is_some_and(fits).into()
            }
            RowsOf::Question(PostgresQuestion::SubscriptionWriters, answer) => {
                let Some(Self::SubscriptionWriters(writers)) = row.own else { return Ok(RowFits::No) };
                let is_whole = answer.single.is_some();
                (is_whole && *target == answer.execution.target && writers.matches_read(answer.execution)).into()
            }
            RowsOf::Dataset(dataset) => row.judge_own(|own| is_brought_by(own.read(), target, partition, &dataset)),
        })
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}

#[cfg(test)]
mod tests;
