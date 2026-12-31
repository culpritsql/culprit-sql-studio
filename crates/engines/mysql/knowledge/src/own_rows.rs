//! Which rows a saved capture of MySQL or MariaDB may hold.

use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    reads::native::operational::counter_set_fits,
    session_memory::SessionMemorySnapshot,
    source_question::MysqlQuestion,
    synthesis::accepts_runtime_distribution,
    thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup},
};
use culprit_model::Result;
use culprit_protocol::{
    DatasetFields, TelemetryCollection,
    captured_snapshot::OperationalSource,
    own_rows::{
        Answered, CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf, SharedBody,
        StoredRow,
    },
};

impl<Observed, Read, Focus> FactOwner for MysqlFact<Observed, Read, Focus> {
    type Dataset = MysqlCaptureDataset;
    type Question = MysqlQuestion;
    const MEMBER_READS: Option<MemberReads<MysqlCaptureDataset>> = None;
}

impl<Observed, Read, Focus, Source, Row> OwnRows<Source, Row> for MysqlFact<Observed, Read, Focus>
where
    Source: RowSource<Row> + OperationalSource<Row, NativeDataset: From<MysqlCaptureDataset> + PartialEq>,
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
        let accepted = |snapshot| self.accepts_scoped_sample(source, snapshot, row.own);
        Ok(source.operational_header().is_some_and(accepted))
    }

    fn row_fits(source: &Source, rows: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        let (target, _) = source.target_partition();
        let dataset = match rows {
            RowsOf::Dataset(dataset) => dataset,
            RowsOf::Question(question, Answered { execution, single }) => {
                let own = row.own;
                let is_its_answer = match question {
                    MysqlQuestion::GroupMemberLog => {
                        own.and_then(Self::member_log).is_some_and(|log| log.matches_read(execution))
                    }
                    MysqlQuestion::ReplicaWriters => {
                        own.and_then(Self::replica_writers).is_some_and(|found| found.matches_read(execution))
                    }
                    MysqlQuestion::ConflictLosers => {
                        own.and_then(Self::conflict_losers).is_some_and(|found| found.matches_read(execution))
                    }
                    // Its answer is activity, which has rows of its own kind.
                    MysqlQuestion::MetadataLockContext => false,
                };
                return Ok((is_its_answer && single.is_some() && *target == execution.target).into());
            }
        };
        let (sample, body) = (row.row.sample(), row.row.shared_body());
        if let DatasetFields::Native(dataset) = dataset {
            let Some(snapshot) = source.operational_header().filter(|_| source.is_bare() && sample.is_plain()) else {
                return Ok(RowFits::No);
            };
            return Ok(match (dataset, row.own, body) {
                (MysqlCaptureDataset::SessionMemory, Some(Self::SessionMemory(point)), _) => {
                    SessionMemorySnapshot::accepts_allocation(target, snapshot, point)
                }
                (MysqlCaptureDataset::RuntimeDistributions, _, Some(SharedBody::RuntimeDistribution(point))) => {
                    accepts_runtime_distribution(target, snapshot, point)
                }
                (MysqlCaptureDataset::ThreadPool, Some(Self::ThreadGroupSession(session)), _) => session.is_valid(),
                (MysqlCaptureDataset::ThreadPool, _, Some(SharedBody::Counters(set))) => {
                    sample.source.as_str() == MARIADB_THREAD_POOL_GROUPS
                        && MariadbThreadGroup::recorded_in(set).is_some()
                }
                _ => false,
            }
            .into());
        }
        if let Some(SharedBody::Counters(set)) = body {
            let collection = TelemetryCollection::Snapshot(dataset);
            return Ok(counter_set_fits(target, collection, sample.source.as_str(), set).into());
        }
        // The rest of MySQL's facts come with a scope, a request or a scan.
        Ok(row.judge_own(|_| false))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}

#[cfg(test)]
mod tests;
