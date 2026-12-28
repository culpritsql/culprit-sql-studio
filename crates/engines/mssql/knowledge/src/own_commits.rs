//! SQL Server's part of the report on commits: its log files, their limits, and who holds the log.

use crate::{
    commit_evidence::{increases, is_log_catalog_file, is_log_io, is_log_space},
    dataset::MssqlDataset,
    facts::{MssqlFact, snapshot::FactIn},
};
use culprit_check_kit::own_commits::{CommitRow, CommitWords, LogSizeRead, LogSizes, OwnCommits, OwnLogGrowth};
use culprit_model::{Result, message};
use culprit_protocol::{
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
    own_rows::HostRow,
    reports::commit_pipeline::CommitPipelineIncrease,
};
use std::borrow::Cow;

impl<Request: Clone, Source: Clone, Row: Clone> OwnCommits for MssqlFact<Request, Source, Row> {
    fn commit_row(&self) -> Option<CommitRow<'_, Self>> {
        match self {
            Self::FileIo(file) if is_log_io(file.kind) => Some(CommitRow::FileIo(file)),
            // Only the transaction that has written to the log is about it, not the other one of the same read.
            Self::MssqlCleanupHorizon(horizon) => {
                let transaction = horizon.oldest_confirmed.as_ref().filter(|oldest| oldest.has_logged_work())?;
                Some(CommitRow::Own(Cow::Owned(Self::MssqlCleanupTransaction(transaction.clone()))))
            }
            Self::MssqlDatabaseFile(file) if !is_log_catalog_file(&file.native_type) => None,
            Self::MssqlOperationalSpace(space) if !is_log_space(space) => None,
            Self::MssqlDatabaseFile(_)
            | Self::MssqlOperationalSpace(_)
            | Self::HyperscaleLogComponent(_)
            | Self::ConfiguredLogRateLimits(_) => Some(CommitRow::Own(Cow::Borrowed(self))),
            _ => None,
        }
    }

    fn commit_words(&self) -> Option<CommitWords> {
        let summary = match self {
            Self::MssqlCleanupTransaction(_) => message!("view.commit_pipeline.context.transaction"),
            Self::MssqlDatabaseFile(_) | Self::MssqlOperationalSpace(_) => {
                message!("view.commit_pipeline.context.allocation")
            }
            Self::HyperscaleLogComponent(_) => message!("view.commit_pipeline.context.hyperscale"),
            Self::ConfiguredLogRateLimits(_) => message!("view.commit_pipeline.context.configuration"),
            _ => return None,
        };
        let limitation = matches!(self, Self::ConfiguredLogRateLimits(_))
            .then(|| message!("view.commit_pipeline.context.configuration_limit").into());
        Some(CommitWords { summary: summary.into(), limitation })
    }
}

impl<Row: HostRow + 'static> OwnLogGrowth for FactIn<Row> {
    const LOG_SIZES: &'static [LogSizes<MssqlDataset>] = increases::SIZES;

    fn log_growth<Session: ActivitySession, Lock: ActivityLock, Source>(
        frame: &ActivityFrameEvidence<'_, ActivityPoint<Session, Lock>, Source>,
        sizes: &[LogSizeRead<'_, Self>],
    ) -> Result<Vec<CommitPipelineIncrease>> {
        increases::growth(frame, sizes)
    }
}

#[cfg(test)]
mod tests;
