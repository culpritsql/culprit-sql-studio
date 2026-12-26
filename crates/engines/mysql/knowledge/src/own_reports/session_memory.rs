//! What each session of an instance has allocated: from a scan, from a saved capture, and as JSON.
//!
//! The memory belongs to the instance. The event that a session was running then is only its context, so neither its
//! database nor its digest enters the report.

use super::MysqlReport;
use crate::{
    facts::MysqlFact,
    session_memory::{self, SessionMemoryObservation, SessionMemorySnapshot},
    synthesis::verify_session_memory,
};
use culprit_check_kit::{
    own_reports::{Explained, Refused, ReportContext},
    presentation::entries::ENTRY_LIMIT,
};
use culprit_model::{
    ObservationBounds, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error, message,
    reports::memory_participants::MemoryParticipantsReport, without_secrets,
};
use culprit_protocol::{CollectionTarget, own_scan::ScanFacts, saved_report::OwnRead};
use serde_json::{Value, json};

pub(super) fn scanned<Row, Read, Focus, Scan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MysqlReport>
where
    Row: 'static,
    Read: 'static,
    Focus: 'static,
    Scan: ScanFacts<MysqlFact<Row, Read, Focus>>,
{
    let mut facts = scan.facts();
    let captured = facts
        .find_map(|fact| if let MysqlFact::SessionMemorySnapshot(captured) = fact { Some(captured) } else { None });
    captured.map(|captured| report(context, captured)).into()
}

fn report(context: &ReportContext<'_>, captured: &SessionMemorySnapshot) -> std::result::Result<MysqlReport, Refused> {
    let refused =
        || Refused { source: captured.source.clone(), reason: message!("view.session_memory.invalid_capture") };
    if !captured.is_valid() {
        return Err(refused());
    }
    let rows: Vec<_> = captured.observations.iter().collect();
    let explained = session_memory::explain(&rows, context.source(&captured.source));
    explained.map(|made| MysqlReport::SessionMemory(Box::new(made))).map_err(|_| refused())
}

pub(super) fn saved<Row, Read, Focus>(read: &OwnRead<'_, MysqlFact<Row, Read, Focus>>) -> Result<MysqlReport> {
    let CollectionTarget::Shared(instance) = &read.context.target else { return Err(locate_error!(invalid())) };
    let bounds = ObservationBounds::new(&read.context.observed_from, &read.context.observed_until)
        .ok_or_else(|| locate_error!(invalid()))?;
    let sessions = read.rows.iter().map(|row| {
        let session = allocations(row.own()?)?;
        verify_session_memory(instance, &bounds, session)?;
        Ok(session)
    });
    let made = session_memory::explain(&sessions.collect::<Result<Vec<_>>>()?, Some(&read.only_outcome()?))?;
    Ok(MysqlReport::SessionMemory(Box::new(made)))
}

fn allocations<Row, Read, Focus>(fact: &MysqlFact<Row, Read, Focus>) -> Result<&SessionMemoryObservation> {
    if let MysqlFact::SessionMemory(session) = fact { Ok(session) } else { Err(locate_error!(invalid())) }
}

/// What a window over the archive lists beside the memory that other engines report.
pub(super) fn in_window(report: &MysqlReport) -> Option<&MemoryParticipantsReport> {
    if let MysqlReport::SessionMemory(report) = report { Some(report) } else { None }
}

pub(super) fn shown(report: &MemoryParticipantsReport, policy: SqlDisclosure) -> Value {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        json!({
            "observation_key": without_secrets(&entry.observation_key).into_owned(),
            "title": entry.title, "explanation": entry.explanation,
            "investigation": entry.investigation, "verify": entry.verify,
        })
    });
    json!({
        "title": report.title,
        "summary": report.summary,
        "source_state": report.source_state,
        "source_reason": report.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "entries_retained": report.entries.len(),
        "entries": entries.collect::<Vec<_>>(),
        "limitations": report.limitations,
    })
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
