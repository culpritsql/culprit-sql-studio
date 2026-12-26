//! Requests that wait for a page. A scan has no recorded activity that could name the incident they belong to.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan, RequestOf, SourceOf},
    request_work::page_waits::report::{PageWaitReport, activity::PageActivity, explain_observations},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{Error, message, t};

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Option<Result<PageWaitReport, Refused>> {
    let read = scan::page_waits(scan)?;
    let report = if read.is_valid_for_database(&context.server.database) {
        let rows: Vec<_> = read.observations.iter().collect();
        let activity: Option<PageActivity<'_, RequestOf<Scan>, SourceOf<Scan>>> = None;
        explain_observations(&rows, context.source(&read.source), activity)
    } else {
        Err(Error::invalid(t!("view.page_waits.invalid_capture")))
    };
    explained(&read.source, message!("view.page_waits.invalid_capture"), report)
}
