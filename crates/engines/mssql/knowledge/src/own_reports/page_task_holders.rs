//! Saved parallel-task page-holder investigation report.
use super::MssqlReport;
use crate::{
    facts::snapshot::{FactIn, RequestIn},
    request_work::page_waits::{
        focus::{PageFollowup, holders::PageTaskHolderFocus},
        report::holders::{PageTaskHolderReport, explain_task_holders},
    },
};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    own_rows::{HostRow, HostSource, StoredRow},
    saved_report::{OwnCompanions, OwnRead},
};
use serde::Serialize;
use serde_json::Value;

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    _: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: HostSource<Row = Row>,
    Row: HostRow<Source = Source>,
    RequestIn<Row>: Serialize,
    PageTaskHolderFocus<RequestIn<Row>>: Serialize,
{
    let integrity = || locate_error!(DeliveryProblem::Integrity.error());
    if read.rows.len() > 1
        || read.execution.is_some()
        || read.description.is_some_and(|source| !source.covers_request())
    {
        return Err(integrity());
    }
    let scope = read.scope.ok_or_else(integrity)?;
    let point = match read.rows.first() {
        Some(row) => {
            if !StoredRow::is_valid(row) || !row.sample.is_plain() {
                return Err(integrity());
            }
            Some(row.own()?)
        }
        None => None,
    };
    let Some(PageFollowup::Holders { focus, observation }) = scope.page_followup(&read.context, point) else {
        return Err(integrity());
    };
    let outcome = read.only_outcome()?;
    let report = explain_task_holders(focus, &read.context, observation, Some(&outcome))?;
    Ok(MssqlReport::PageTaskHolders(Box::new(report)))
}

pub fn text(report: &PageTaskHolderReport) -> String {
    crate::presentation::page_task_holders(report)
}

pub fn shown(report: &PageTaskHolderReport, _: SqlDisclosure) -> Value {
    serde_json::to_value(report).unwrap_or(Value::Null)
}
