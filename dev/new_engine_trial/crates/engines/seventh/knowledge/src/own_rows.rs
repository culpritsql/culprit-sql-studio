//! Which rows a saved capture of the trial engine may hold. Its only fact stands in a live scan, so there are none.

use crate::facts::SeventhFact;
use culprit_model::Result;
use culprit_protocol::own_rows::{CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowView, RowsOf};
use std::convert::Infallible;

impl FactOwner for SeventhFact {
    type Dataset = Infallible;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl<Source, Row> OwnRows<Source, Row> for SeventhFact {
    fn reserves(source: &str) -> bool {
        source == crate::CACHE_FILE
    }

    fn check_read(_: &Source, _: Option<&Self>) -> Result<()> {
        Ok(())
    }

    fn scope_holds(&self, _: &Source, _: RowView<'_, Self, Row>) -> Result<bool> {
        Ok(false)
    }

    fn row_fits(_: &Source, _: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        Ok(row.judge_own(|_| false))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}
