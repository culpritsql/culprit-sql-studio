//! Which rows a saved capture of SQLite may hold.

use crate::evidence::SqliteFact;
use culprit_model::Result;
use culprit_protocol::own_rows::{FactOwner, MemberReads, OwnRows, RowFits, RowView, RowsOf};
use std::convert::Infallible;

impl FactOwner for SqliteFact {
    type Dataset = Infallible;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl<Source, Row> OwnRows<Source, Row> for SqliteFact {
    /// The host's own rules for a read are enough.
    fn check_read(_: &Source, _: Option<&Self>) -> Result<()> {
        Ok(())
    }

    /// SQLite's reads record no scope.
    fn scope_holds(&self, _: &Source, _: RowView<'_, Self, Row>) -> Result<bool> {
        Ok(false)
    }

    /// What SQLite measures about its file stands in a scan, not in rows of a capture.
    fn row_fits(_: &Source, _: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        Ok(row.judge_own(|own| match own {
            Self::FileHealth(_) | Self::BrokenForeignKeys(_) => false,
        }))
    }
}
