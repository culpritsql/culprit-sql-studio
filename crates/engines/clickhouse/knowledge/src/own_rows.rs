//! Which rows a saved capture of ClickHouse may hold.

use crate::{
    evidence::{ClickHouseInvestigation, ClickHouseObservation, ClickhouseFact, OperationalSource},
    reads::{ReadScope, check_operational_header, operational_point_fits},
};
use culprit_model::{Result, error_detail::CollectionStop, locate_error};
use culprit_protocol::{
    CollectionDescriptionFields, DatasetFields,
    own_rows::{CatalogEntry, FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf, describe},
};
use std::convert::Infallible;

impl FactOwner for ClickhouseFact {
    type Dataset = Infallible;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl<Source: RowSource<Row>, Row> OwnRows<Source, Row> for ClickhouseFact {
    fn reserves(source: &str) -> bool {
        OperationalSource::from_name(source).is_some()
    }

    fn check_read(source: &Source, scope: Option<&Self>) -> Result<()> {
        if reads_system_tables(source) { check_operational_header(&described(source, scope)?) } else { Ok(()) }
    }

    fn scope_holds(&self, source: &Source, row: RowView<'_, Self, Row>) -> Result<bool> {
        Ok(match (self, row.own) {
            (Self::ClickHouseInvestigationScope { focus }, Some(Self::Observation(point))) => {
                fits(point, source, Some(focus))
            }
            (Self::ClickHouseInvestigationScope { .. }, _) => false,
            // Samples, which no read records about itself.
            (Self::Observation(_) | Self::CurrentRequestWork(_), _) => false,
        })
    }

    fn row_fits(source: &Source, _: RowsOf<'_, Self>, row: RowView<'_, Self, Row>) -> Result<RowFits> {
        Ok(row.judge_own(|own| match own {
            Self::Observation(point) => source.is_bare() && fits(point, source, None),
            // Its host checks a followed request against the request's own receipt.
            Self::CurrentRequestWork(_) => false,
            Self::ClickHouseInvestigationScope { .. } => false,
        }))
    }

    /// The host's own rules for a setting or a definition are enough.
    fn entry_fits(_: &Source, _: CatalogEntry<'_>) -> Result<RowFits> {
        Ok(RowFits::NoRule)
    }
}

/// Its other captures are about activity, and the host checks the receipts of those.
fn reads_system_tables<Row>(source: &impl RowSource<Row>) -> bool {
    source.operational_header().is_some_and(|snapshot| matches!(snapshot.dataset, DatasetFields::Operational))
}

/// A read of the system tables in ClickHouse's own terms. One that follows a request recorded the request, and any other
/// recorded nothing.
pub(crate) fn described<Row>(
    source: &impl RowSource<Row>,
    scope: Option<&ClickhouseFact>,
) -> Result<CollectionDescriptionFields<ReadScope>> {
    let invalid = || locate_error!(CollectionStop::InvalidPage.error());
    let focus = scope.map(|fact| fact.investigation().ok_or_else(invalid)).transpose()?;
    if focus.is_none() && !source.is_bare() {
        return Err(invalid());
    }
    describe(source, |target, name| ReadScope::bind_operational(target, name, focus))
}

fn fits<Row>(
    point: &ClickHouseObservation,
    source: &impl RowSource<Row>,
    focus: Option<&ClickHouseInvestigation>,
) -> bool {
    reads_system_tables(source)
        && describe(source, |target, name| ReadScope::bind_operational(target, name, focus)).is_ok_and(|description| {
            check_operational_header(&description).is_ok() && operational_point_fits(&description, point)
        })
}

#[cfg(test)]
mod tests;
