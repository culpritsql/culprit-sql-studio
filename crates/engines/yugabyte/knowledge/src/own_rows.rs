//! Which rows a saved capture of YugabyteDB may hold.

use crate::evidence::YugabyteFact;
use culprit_model::Result;
use culprit_protocol::own_rows::{CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf};
use std::convert::Infallible;

impl<Read> FactOwner for YugabyteFact<Read> {
    type Dataset = Infallible;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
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

    fn row_fits(source: &Source, _: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        Ok(row.judge_own(|own| match own {
            Self::Termination(point) => source.operational_header().is_some_and(|snapshot| {
                let (target, partition) = source.target_partition();
                point.fits_capture(target, partition, source.source_name(), snapshot)
            }),
            // Its host checks a followed request against the request's own receipt.
            Self::MaintenanceProgress(_) => false,
            // Parts of a scan.
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => false,
        }))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}
