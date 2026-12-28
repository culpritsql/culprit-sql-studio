//! Saved page-wait writer candidate investigation report.
use super::MssqlReport;
use crate::{
    facts::snapshot::{FactIn, RequestIn},
    request_work::page_waits::{
        focus::{PageFollowup, writers::PageWaitWriterFocus},
        report::writers::{PageWaitWriterReport, explain_writers},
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
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: HostSource<Row = Row>,
    Row: HostRow<Source = Source>,
    RequestIn<Row>: Serialize,
    PageWaitWriterFocus<RequestIn<Row>>: Serialize,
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
    let Some(PageFollowup::Writers { focus, observation }) = scope.page_followup(&read.context, point) else {
        return Err(integrity());
    };
    let outcome = read.only_outcome()?;
    let access = companions.require_access()?;
    access.require_owner(read.context.target.engine())?;
    let report = explain_writers(focus, &read.context, observation, Some(&outcome), access.resolved())?;
    Ok(MssqlReport::PageWaitWriters(Box::new(report)))
}

pub fn text(report: &PageWaitWriterReport) -> String {
    crate::presentation::page_wait_writers(report)
}

pub fn shown(report: &PageWaitWriterReport, _: SqlDisclosure) -> Value {
    serde_json::to_value(report).unwrap_or(Value::Null)
}
