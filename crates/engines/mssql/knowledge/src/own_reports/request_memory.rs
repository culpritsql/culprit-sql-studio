//! Who holds query memory and who waits for it.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan},
    request_work::memory::report::RequestMemoryEvidence,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{Error, message, reports::memory_participants::MemoryParticipantsReport, t};

pub fn scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<MemoryParticipantsReport, Refused>> {
    let read = scan::request_memory(scan)?;
    let report = if read.is_valid_for_database(&context.server.database) {
        let rows: Vec<_> = read.observations.iter().collect();
        RequestMemoryEvidence { context: &read.context, observations: &rows }
            .explain_in(context.source(&read.source), context.access)
    } else {
        Err(Error::invalid(t!("view.request_memory.invalid_capture")))
    };
    explained(&read.source, message!("view.request_memory.invalid_capture"), report)
}
