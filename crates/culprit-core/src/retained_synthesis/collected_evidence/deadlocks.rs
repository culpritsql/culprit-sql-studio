//! The deadlocks of a saved read, and how often each of them came back in a day.
use super::{Result, RetainedAccess, RetainedCoverage, invalid, own::read_of};
use crate::{
    SnapshotDraft as Snapshot,
    evidence::NativeProjection,
    telemetry::{DiagnosticEpisode, TelemetryRecord},
};
use culprit_checks::{
    deadlocks::incident::CameBack,
    ledger::{self, ReadDeadlock, SeenDeadlocks, see_deadlocks},
};
use culprit_evidence::original_projection::{deadlocks::History, finding::OperationalEvidence};
use culprit_model::{
    Digest, UtcInstant,
    ledger::{EarlierPages, HourPage},
    locate_error,
    plan::deadlock::{Deadlock, DeadlockGroup},
};
use culprit_protocol::DeadlockEvent;
use std::collections::{BTreeMap, BTreeSet};

/// Puts them into the snapshot. `earlier` has the hours before, and only with them somebody knows more than this read.
pub(super) fn read(
    original: &NativeProjection<'_>,
    earlier: Option<&EarlierPages>,
    engine: RetainedAccess<'_>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<Option<SeenDeadlocks>> {
    let history = original.source().retained_deadlocks(engine.owner())?;
    let complete = original.is_read_complete();
    let rows = original.records().iter().zip(events(original));
    let report = history.report(rows.map(|(row, event)| Ok((row.row_ordinal(), event?))), complete, measured)?;
    RetainedCoverage::record(&mut snapshot.sources, History::source_outcome(report.as_ref(), complete)?);
    let seen = match (&report, earlier) {
        (Some(_), Some(earlier)) => Some(seen(original, &history, &earlier.hours)?),
        _ => None,
    };
    snapshot.deadlocks = report;
    Ok(seen)
}

/// What makes the report of this row the same as another one: which deadlocks it has, however often it has each of them.
/// Only their patterns and names. A text that isn't a name could be anything of a statement, so it's left out.
pub(in crate::retained_synthesis) fn groups_of_row(
    original: &NativeProjection<'_>,
    position: usize,
    engine: RetainedAccess<'_>,
) -> Result<BTreeSet<DeadlockGroup>> {
    let event = events(original).nth(position).ok_or_else(|| locate_error!(invalid()))??;
    let owner = engine.owner();
    let named = |deadlock: &Deadlock| {
        let mut group = deadlock.group();
        group.share(owner.grammar());
        group
    };
    Ok(original.source().retained_deadlocks(owner)?.deadlocks(event)?.iter().map(named).collect())
}

/// How often the deadlock of this report came back in the day until then, and how often this report has it. Of several, it's
/// the one that came back most often. `saved` has the hours before.
pub(in crate::retained_synthesis) fn times_until_row(
    original: &NativeProjection<'_>,
    position: usize,
    engine: RetainedAccess<'_>,
    saved: &[HourPage],
) -> Result<CameBack> {
    let history = original.source().retained_deadlocks(engine.owner())?;
    let event = events(original).nth(position).ok_or_else(|| locate_error!(invalid()))??;
    let at = UtcInstant::parse(&event.at)?;
    let read = read_of(original)?;
    // The analysis of the read itself can come after this one.
    let mut pages = seen(original, &history, saved)?.pages;
    pages.extend(saved.iter().filter(|page| page.scope == read.scope).cloned());
    let mut here = BTreeMap::<_, u32>::new();
    for deadlock in history.deadlocks(event)? {
        *here.entry(deadlock.group()).or_default() += 1;
    }
    let kinds = here.len();
    let times = here.into_iter().map(|(group, here)| (ledger::times_until(&pages, &group, &at), here));
    let (times, here) = times.max().ok_or_else(|| locate_error!(invalid()))?;
    Ok(CameBack { times, here, kinds })
}

fn seen(original: &NativeProjection<'_>, history: &History<'_>, saved: &[HourPage]) -> Result<SeenDeadlocks> {
    let read = |(position, event): (usize, Result<&DeadlockEvent>)| {
        let record = &original.records()[position].row().record;
        let opened = DiagnosticEpisode::opened_by_row(original.source(), record, &original.reference(position)?)?;
        Ok((history.deadlocks(event?)?, opened))
    };
    let reports: Vec<(Vec<Deadlock>, Option<Digest>)> =
        events(original).enumerate().map(read).collect::<Result<_>>()?;
    let mut deadlocks = Vec::new();
    for (of_one_report, incident) in &reports {
        deadlocks.extend(of_one_report.iter().map(|graph| ReadDeadlock { graph, incident: incident.clone() }));
    }
    see_deadlocks(&read_of(original)?, &deadlocks, saved)
}

/// In the order of the capture.
fn events<'a>(original: &'a NativeProjection<'a>) -> impl Iterator<Item = Result<&'a DeadlockEvent>> {
    original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Deadlock(event) => Ok(event),
        _ => Err(locate_error!(invalid())),
    })
}
