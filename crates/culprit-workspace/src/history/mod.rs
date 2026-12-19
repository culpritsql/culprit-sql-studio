//! What changed between scans. Each scan compares itself with the scan before it (tables, columns, indexes, settings,
//! version, restarts, a workload statistics reset, optimizer statistics) and keeps the result next to its report as
//! `<snapshot id>.events.json`, together with the changes the database dated itself. Reading a timeline is then a
//! matter of reading small files; a report whose file couldn't be written is compared the first time it is read.

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use culprit_core::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_model::changes::epoch;
use culprit_model::events::in_range;

use crate::{private_fs, reports};

#[cfg(test)]
use culprit_checks::views::history_diff::setting_text;
use culprit_core::analysis::history::{EventHistory, MAX_BACKFILL};

pub const EVENTS_SUFFIX: &str = ".events.json";

fn path(dir: &Path, id: &str) -> Option<PathBuf> {
    Some(reports::report_path(dir, id).ok()?.with_extension(EVENTS_SUFFIX.trim_start_matches('.')))
}

#[derive(Serialize, Deserialize)]
pub(super) struct EventRecord {
    pub(super) inputs: Vec<culprit_model::identity::ScanReference>,
    pub(super) events: Vec<ChangeEvent>,
}

fn read_record(dir: &Path, id: &str) -> Option<EventRecord> {
    const MAX_EVENT_BYTES: u64 = 16 * 1024 * 1024;
    let bytes = crate::private_fs::read_regular_bounded(&path(dir, id)?, MAX_EVENT_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
fn read(dir: &Path, id: &str) -> Option<EventRecord> {
    let mut record = read_record(dir, id)?;
    render_events(&mut record.events);
    Some(record)
}

fn render_events(events: &mut [ChangeEvent]) {
    for event in events {
        event.refresh_language();
    }
}

fn append_cached(
    mut record: EventRecord,
    current: Option<&Snapshot>,
    end: f64,
    events: &mut Vec<ChangeEvent>,
    inputs: &mut Vec<culprit_model::identity::ScanReference>,
) {
    if current.is_none_or(|scan| {
        !record.inputs.is_empty() && record.inputs.iter().all(|reference| reference_matches(reference, scan, end))
    }) {
        render_events(&mut record.events);
        events.extend(record.events);
        inputs.extend(record.inputs);
    }
}

fn event_inputs(current: &Snapshot, previous: Option<&Snapshot>) -> Vec<culprit_model::identity::ScanReference> {
    let mut inputs = vec![culprit_model::identity::ScanReference::from(current)];
    if let Some(previous) = previous
        .filter(|p| p.same_database(current) && culprit_checks::history::scan_precedes(&p.taken_at, &current.taken_at))
    {
        inputs.push(culprit_model::identity::ScanReference::from(previous));
    }
    inputs
}

/// Keep a scan's changes ([`diff`]) next to its report. Never fails a scan: problems leave no file, and the scan is
/// compared again the first time it is read.
pub(crate) fn keep_scan(dir: &Path, current: &Snapshot, previous: Option<&Snapshot>, events: &[ChangeEvent]) {
    let Some(destination) = path(dir, &current.id) else { return };
    let mut events = events.to_vec();
    for event in &mut events {
        event.clear_rendered_text();
    }
    let record = EventRecord { inputs: event_inputs(current, previous), events };
    if let Ok(json) = serde_json::to_vec(&record) {
        let _ = private_fs::write_atomic(&destination, &json);
    }
}

/// Everything Culprit's scans noticed in `[start, end]` (epoch seconds), oldest first.
pub fn events(
    dir: &Path,
    start: f64,
    end: f64,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<Vec<ChangeEvent>> {
    Ok(events_traced(dir, start, end, None, roster)?.events)
}

pub(super) fn events_traced(
    dir: &Path,
    start: f64,
    end: f64,
    current: Option<&Snapshot>,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<EventHistory> {
    let EventHistory { events, inputs } = read_candidates(dir, start, end, current, roster)?;
    Ok(EventHistory { events: in_range(events, start, end), inputs })
}

/// Load admitted records before the caller applies its clock precision and reconciles event identities.
pub(super) fn read_candidates(
    dir: &Path,
    start: f64,
    end: f64,
    current: Option<&Snapshot>,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<EventHistory> {
    let ids = reports::try_report_ids(dir)?;
    let mut out = Vec::new();
    let mut inputs = Vec::new();
    let mut full_reads = 0;
    let mut previous: Option<Snapshot> = None;
    for (i, id) in ids.iter().enumerate() {
        // A scan's file holds what happened since the scan before it (or, for the first, what the database dated).
        let wanted = reports::id_epoch(id).is_some_and(|t| t >= start - 1.0 && (current.is_none() || t <= end));
        if !wanted {
            previous = None;
            continue;
        }
        let mut cached = read_record(dir, id)
            .filter(|record| reports::admit_history(&(&record.inputs, &record.events), roster).is_ok());
        if let Some(record) =
            cached.take_if(|record| !record.events.iter().any(crate::analysis::requires_native_job_receipt))
        {
            append_cached(record, current, end, &mut out, &mut inputs);
            previous = None;
            continue;
        }
        if full_reads >= MAX_BACKFILL {
            previous = None;
            continue;
        }
        full_reads += 1;
        let file = reports::report_path(dir, id)?;
        let (scan, input, mut recorded) = reports::load_timeline_scan(&file, roster)?;
        if let Some(record) = cached
            && crate::analysis::validate_recorded_changes(&input.snapshot, &record.events).is_ok()
        {
            append_cached(record, current, end, &mut out, &mut inputs);
            previous = None;
            continue;
        }
        render_events(&mut recorded);
        let before = match previous.take() {
            Some(scan) => Some(scan),
            None => i
                .checked_sub(1)
                .and_then(|index| ids.get(index))
                .map(|prior| reports::load_snapshot_for_history(&reports::report_path(dir, prior)?, roster))
                .transpose()?,
        };
        let engine = roster.require(&scan.server.engine)?;
        let events = culprit_core::analysis::history_diff::diff_in(
            before.as_ref(),
            &scan,
            recorded,
            culprit_model::engine_access::EngineAccess::admitted(engine),
        );
        let references = event_inputs(&scan, before.as_ref());
        if current.is_none_or(|s| references.iter().all(|r| reference_matches(r, s, end))) {
            inputs.extend(references);
            out.extend(events.iter().cloned());
        }
        keep_scan(dir, &scan, before.as_ref(), &events);
        previous = Some(scan);
    }
    if current.is_some() {
        // An interval ending after this scan cannot date an index yet, even if its beginning is inside the window.
        out.retain(|e| e.end() <= end);
    }
    Ok(EventHistory { events: out, inputs })
}

fn reference_matches(reference: &culprit_model::identity::ScanReference, current: &Snapshot, end: f64) -> bool {
    epoch(&reference.taken_at).is_some_and(|t| t <= end)
        && reference.database.as_ref().is_some_and(|db| db.comparison(&current.database_identity()).allows_comparison())
}
