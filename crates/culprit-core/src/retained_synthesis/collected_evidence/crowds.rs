//! What many sessions of a saved poll wait for together, and in how many hours earlier polls showed the same.
use super::{Result, invalid, own};
use crate::{
    evidence::NativeProjection,
    retained_synthesis::activity,
    telemetry::{ActivityObservation, TelemetryRecord},
};
use culprit_checks::{
    blocking::{Crowd, crowds},
    ledger::{SeenCrowds, see_crowds},
    repeated_wait::subject_key,
};
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_model::{UtcInstant, locate_error, wait_resources::RepeatedWait};
use culprit_protocol::saved_scan::CaptureSubject;

/// Whether nobody waits together. Most polls are like that, and then no check has to run.
pub(crate) fn is_quiet_poll(original: &NativeProjection<'_>) -> Result<bool> {
    if original.source().observation.activity().is_none() {
        return Ok(false);
    }
    Ok(of_poll(original, &sessions(original)?)?.is_empty())
}

/// The polls of the hours before are in `beside`. Every session that waits is one that its finding rests on.
pub(super) fn read(
    original: &NativeProjection<'_>,
    beside: own::Beside<'_>,
    measured: &mut OperationalEvidence,
) -> Result<SeenCrowds> {
    let source = original.source();
    let poll = source.observation.activity().ok_or_else(|| locate_error!(invalid()))?;
    let at = UtcInstant::parse(&poll.at).map_err(|_| locate_error!(invalid()))?;
    let sessions = sessions(original)?;
    let crowds = of_poll(original, &sessions)?;
    let seen: Vec<_> = crowds.iter().map(Crowd::seen).collect();
    let saved = beside.earlier.map_or(&[][..], |earlier| &earlier.hours);
    let server = own::server_of(source)?;
    let started = source.partition.native_epoch();
    let seen = see_crowds(&own::read_of(original)?, server.as_deref(), &at, started, &seen, saved)?;
    for RepeatedWait { thing, .. } in &seen.new_hours {
        let crowd = crowds.iter().filter(|crowd| crowd.thing.subject == thing.subject);
        for row in crowd.flat_map(|crowd| &crowd.waiting) {
            let position = sessions.iter().position(|session| std::ptr::eq(*session, *row));
            measured.record_subject(subject_key(&thing.subject), position.ok_or_else(|| locate_error!(invalid()))?);
        }
    }
    Ok(seen)
}

/// In the order of the capture.
fn sessions<'a>(original: &'a NativeProjection<'a>) -> Result<Vec<&'a ActivityObservation>> {
    activity::recorded(original)?;
    let rows = original.records().iter().map(|row| &row.row().record);
    rows.map(|record| TelemetryRecord::activity_observation(record).ok_or_else(|| locate_error!(invalid()))).collect()
}

fn of_poll<'a>(
    original: &NativeProjection<'_>,
    sessions: &[&'a ActivityObservation],
) -> Result<Vec<Crowd<'a, ActivityObservation>>> {
    let subject = CaptureSubject::of(&original.source().target).ok_or_else(|| locate_error!(invalid()))?;
    let captures = own::captures_of(&original.source().target.engine());
    let name = captures.shared_waits(subject).ok_or_else(|| locate_error!(invalid()))?;
    Ok(crowds(sessions.iter().copied(), name))
}
