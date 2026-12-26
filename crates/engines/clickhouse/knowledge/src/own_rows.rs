//! Which rows a saved capture of ClickHouse may hold.

use crate::{
    evidence::{ClickHouseInvestigation, ClickHouseObservation, ClickhouseFact},
    reads::{NativeRow, ReadScope, check_operational_header},
};
use culprit_model::Result;
use culprit_protocol::{
    DatasetFields,
    own_rows::{FactOwner, MemberReads, OwnRows, RowFits, RowSource, RowView, RowsOf, describe},
};
use std::convert::Infallible;

impl FactOwner for ClickhouseFact {
    type Dataset = Infallible;
    type Question = Infallible;
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl<Source: RowSource<Row>, Row> OwnRows<Source, Row> for ClickhouseFact {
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
}

fn fits<Row>(
    point: &ClickHouseObservation,
    source: &impl RowSource<Row>,
    focus: Option<&ClickHouseInvestigation>,
) -> bool {
    let operational =
        source.operational_header().is_some_and(|snapshot| matches!(snapshot.dataset, DatasetFields::Operational));
    operational
        && describe(source, |target, name| ReadScope::bind_operational(target, name, focus))
            .is_ok_and(|description| check_operational_header(&description).is_ok() && point.fits(&description))
}

#[cfg(test)]
mod tests;
