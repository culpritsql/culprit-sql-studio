//! Which rows a saved capture of YugabyteDB may hold.

use crate::{capture_dataset::YugabyteCaptureDataset, evidence::YugabyteFact, source_question::YugabyteQuestion};
use culprit_model::Result;
use culprit_protocol::own_rows::{
    Answered, CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf,
};

impl<Read> FactOwner for YugabyteFact<Read> {
    type Dataset = YugabyteCaptureDataset;
    type Question = YugabyteQuestion;
    const MEMBER_READS: Option<MemberReads<YugabyteCaptureDataset>> = None;
}

impl<Read, Source: RowSource<Row>, Row> OwnRows<Source, Row> for YugabyteFact<Read> {
    /// Its sources have the names of the server's own views, which another engine may use too.
    fn reserves(_: &str) -> bool {
        false
    }

    /// The host's own rules for a read are enough.
    fn check_read(_: &Source, _: Option<&Self>) -> Result<()> {
        Ok(())
    }

    /// YugabyteDB's reads record no scope.
    fn scope_holds(&self, _: &Source, _: RowView<'_, Self, Row>) -> Result<bool> {
        Ok(false)
    }

    fn row_fits(source: &Source, rows: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        if let RowsOf::Question(YugabyteQuestion::NodeWork, Answered { execution, single }) = rows {
            let fits = single.is_some() && *source.target_partition().0 == execution.target;
            let work = row.own.and_then(Self::node_work);
            return Ok((fits && work.is_some_and(|work| work.matches_read(execution))).into());
        }
        Ok(row.judge_own(|own| match own {
            Self::Termination(point) => source.state_read().is_some_and(|read| {
                let (target, partition) = source.target_partition();
                point.fits_read(target, partition, source.source_name(), read)
            }),
            // Its host checks a followed request against the request's own receipt.
            Self::MaintenanceProgress(_) => false,
            // It answers a question, and only that capture may hold it.
            Self::NodeWork(_) | Self::SourceQuestion(_) => false,
            // The host's rules for a log compare them with the read that brought them.
            Self::LoggedFailure(_) => false,
            // Parts of a scan.
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::LogFailures(_)
            | Self::MaintenanceProgressRead(_) => false,
        }))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}
