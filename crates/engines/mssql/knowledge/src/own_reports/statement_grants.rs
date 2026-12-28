//! Saved cached-statement memory-grant statistics report.
use super::MssqlReport;
use crate::{
    facts::{MssqlFact, snapshot::FactIn},
    plan_cache::{grants::StatementGrantSnapshot, grants_report, runtime::read::StatementSource},
};
use culprit_model::{MeasurementScope, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_mssql_portable::reports::statements::StatementGrantReport;
use culprit_protocol::{
    own_rows::{HostRow, RequestIn, StoredRow},
    saved_report::{OwnCompanions, OwnRead},
};
use serde_json::Value;

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    _: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: StatementSource + Clone,
    Row: HostRow<Source = Source>,
{
    if read.scope.is_some() || read.execution.is_some() {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let description = read.description.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    let outcome = read.only_outcome()?;
    let observations = read
        .rows
        .iter()
        .map(|row| match row.own()? {
            MssqlFact::MssqlStatementGrants(grant)
                if StoredRow::is_valid(row) && row.sample.is_plain_at(MeasurementScope::Database) =>
            {
                Ok(grant.as_ref().clone())
            }
            _ => Err(locate_error!(DeliveryProblem::Integrity.error())),
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = StatementGrantSnapshot {
        capture: read.capture.capture.clone(),
        description: description.clone(),
        observations,
    };
    let report = grants_report::explain(&[snapshot], &[outcome], read.is_complete())?;
    Ok(MssqlReport::StatementGrants(Box::new(report)))
}

pub fn text(report: &StatementGrantReport) -> String {
    crate::presentation::statement_grants(report)
}

pub fn shown(report: &StatementGrantReport, _: SqlDisclosure) -> Value {
    serde_json::to_value(report).unwrap_or(Value::Null)
}
