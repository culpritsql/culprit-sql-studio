//! What changed between scans. Each scan compares itself with the scan before it (tables, columns, indexes, settings,
//! version, restarts, a workload statistics reset, optimizer statistics) and keeps the result next to its report as
//! `<snapshot id>.events.json`, together with the changes the database dated itself. Reading a timeline is then a
//! matter of reading small files; a report whose file couldn't be written is compared the first time it is read.

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use culprit_core::{ChangeEvent, SnapshotDraft as Snapshot};
use culprit_model::changes::{dated_time, epoch};
use culprit_model::events::in_range;
use culprit_model::{Error, format, i18n::ReportText, t};

use crate::{private_fs, reports};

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
    let Candidates { history, missing } = read_candidates(dir, start, end, current, roster)?;
    if let Some((_, error)) = missing.unreadable.into_iter().next() {
        return Err(error);
    }
    Ok(EventHistory { events: in_range(history.events, start, end), ..history })
}

/// The events of the saved scans, and which scans they lack.
pub(super) struct Candidates {
    pub(super) history: EventHistory,
    pub(super) missing: Missing,
}

/// Without these a timeline would say that nothing changed.
#[derive(Default)]
pub(super) struct Missing {
    /// Scans of the period that were left out, because a timeline opens only [`MAX_BACKFILL`] reports.
    pub(super) unopened: usize,
    pub(super) unopened_until: Option<String>,
    /// Reports that can't be read, oldest first.
    pub(super) unreadable: Vec<(PathBuf, Error)>,
}

impl Missing {
    /// Sentences for the person who reads the timeline.
    pub(super) fn notes(&self) -> impl Iterator<Item = ReportText> {
        let unopened = self.unopened_until.as_deref().map(|until| {
            ReportText::worded(|| {
                t!(
                    "engine.events.unopened_scans",
                    until = dated_time(until),
                    n = self.unopened,
                    count = format::digits(self.unopened.to_string()),
                    max = format::digits(MAX_BACKFILL.to_string())
                )
            })
        });
        let unreadable = self.unreadable.last().map(|(file, _)| {
            ReportText::worded(|| {
                t!(
                    "engine.events.unreadable_scans",
                    n = self.unreadable.len(),
                    count = format::digits(self.unreadable.len().to_string()),
                    file = file.display().to_string()
                )
            })
        });
        unopened.into_iter().chain(unreadable)
    }
}

/// Where the changes of one scan come from.
enum Changes {
    /// They were kept next to the report.
    Kept(EventRecord),
    /// Only the report tells them, or proves the kept ones.
    InReport(Option<EventRecord>),
}

/// The newest scans of the period first, so a long history loses its oldest changes. The first scan after the period
/// still tells about its end, and later ones don't.
fn newest_first(ids: &[String], end: f64) -> (usize, impl Iterator<Item = usize>) {
    let ended = ids.iter().position(|id| reports::id_epoch(id).is_some_and(|at| at >= end));
    let period = ended.map_or(ids.len(), |first_after| first_after + 1);
    (period, (0..period).rev().chain(period..ids.len()))
}

/// Load admitted records before the caller applies its clock precision and reconciles event identities.
pub(super) fn read_candidates(
    dir: &Path,
    start: f64,
    end: f64,
    current: Option<&Snapshot>,
    roster: &culprit_model::Roster,
) -> culprit_model::error::Result<Candidates> {
    let ids = reports::report_ids(dir)?;
    let (mut out, mut inputs) = (Vec::new(), Vec::new());
    let (mut missing, mut unread_until) = (Missing::default(), None);
    let mut sources: Vec<Option<Changes>> = ids.iter().map(|_| None).collect();
    let mut to_open = 0;
    let (period, order) = newest_first(&ids, end);
    for i in order {
        let id = &ids[i];
        // A scan's file holds what happened since the scan before it (or, for the first, what the database dated).
        let wanted = reports::id_epoch(id).is_some_and(|t| t >= start - 1.0 && (current.is_none() || t <= end));
        if !wanted {
            continue;
        }
        let kept = read_record(dir, id)
            .filter(|record| reports::admit_history(&(&record.inputs, &record.events), roster).is_ok());
        let source = match kept {
            Some(record) if !record.events.iter().any(crate::analysis::requires_native_job_receipt) => {
                Changes::Kept(record)
            }
            kept if to_open < MAX_BACKFILL => {
                to_open += 1;
                Changes::InReport(kept)
            }
            kept => {
                if i < period {
                    missing.unopened += 1;
                    missing.unopened_until = missing.unopened_until.or_else(|| reports::id_instant(id));
                    if kept.is_none() {
                        unread_until = unread_until.or_else(|| reports::id_instant(id));
                    }
                }
                let Some(record) = kept else { continue };
                Changes::Kept(without_job_runs(record))
            }
        };
        sources[i] = Some(source);
    }

    let mut previous: Option<Snapshot> = None;
    for (i, source) in sources.into_iter().enumerate() {
        let before = previous.take();
        let kept = match source {
            None => continue,
            Some(Changes::Kept(record)) => {
                append_cached(record, current, end, &mut out, &mut inputs);
                continue;
            }
            Some(Changes::InReport(kept)) => kept,
        };
        let file = reports::report_path(dir, &ids[i])?;
        let (scan, input, mut recorded) = match reports::load_timeline_scan(&file, roster) {
            Ok(read) => read,
            Err(error) => {
                missing.unreadable.push((file, error));
                if let Some(record) = kept {
                    append_cached(without_job_runs(record), current, end, &mut out, &mut inputs);
                }
                continue;
            }
        };
        if let Some(record) = kept
            && crate::analysis::validate_recorded_changes(&input.snapshot, &record.events).is_ok()
        {
            append_cached(record, current, end, &mut out, &mut inputs);
            continue;
        }
        render_events(&mut recorded);
        let mut compared = true;
        let before = match (before, i.checked_sub(1)) {
            (None, Some(prior)) => {
                let file = reports::report_path(dir, &ids[prior])?;
                match reports::load_snapshot_for_history(&file, roster) {
                    Ok(before) => Some(before),
                    Err(error) => {
                        compared = false;
                        if missing.unreadable.last().is_none_or(|(known, _)| *known != file) {
                            missing.unreadable.push((file, error));
                        }
                        None
                    }
                }
            }
            (before, _) => before,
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
        // Without the report before it this isn't all that the scan noticed, so the next reader looks again.
        if compared {
            keep_scan(dir, &scan, before.as_ref(), &events);
        }
        previous = Some(scan);
    }
    if current.is_some() {
        // An interval ending after this scan cannot date an index yet, even if its beginning is inside the window.
        out.retain(|e| e.end() <= end);
    }
    Ok(Candidates { history: EventHistory { events: out, inputs, unread_until }, missing })
}

/// What a kept record tells without its report. A job's run needs the receipt in the report.
fn without_job_runs(mut record: EventRecord) -> EventRecord {
    record.events.retain(|event| !crate::analysis::requires_native_job_receipt(event));
    record
}

fn reference_matches(reference: &culprit_model::identity::ScanReference, current: &Snapshot, end: f64) -> bool {
    epoch(&reference.taken_at).is_some_and(|t| t <= end)
        && reference.database.as_ref().is_some_and(|db| db.comparison(&current.database_identity()).allows_comparison())
}
