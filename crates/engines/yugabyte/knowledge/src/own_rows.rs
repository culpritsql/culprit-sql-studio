//! Which rows a saved capture of YugabyteDB may hold.

use crate::{capture_dataset::YugabyteCaptureDataset, evidence::YugabyteFact, source_question::YugabyteQuestion};
use culprit_model::Result;
use culprit_protocol::{
    DatasetFields,
    own_rows::{Answered, CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf},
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
        let dataset = match rows {
            RowsOf::Question(YugabyteQuestion::NodeWork, Answered { execution, single }) => {
                let fits = single.is_some() && *source.target_partition().0 == execution.target;
                let work = row.own.and_then(Self::node_work);
                return Ok((fits && work.is_some_and(|work| work.matches_read(execution))).into());
            }
            RowsOf::Dataset(DatasetFields::Native(dataset)) => Some(dataset),
            RowsOf::Dataset(_) => None,
        };
        Ok(row.judge_own(|own| match own {
            Self::Termination(point) => source.state_read().is_some_and(|read| {
                let (target, partition) = source.target_partition();
                point.fits_read(target, partition, source.source_name(), read)
            }),
            // The host checks the row of a followed request against the request's own receipt, and the rows of a log against
            // the read that brought them. Only an answer may hold what answers a question, and a scan has whole reads.
            _ => dataset.is_some_and(|dataset| !dataset.answers_a_question() && dataset.holds(own)),
        }))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}
