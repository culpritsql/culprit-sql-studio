//! Exact intervals from one outbox can supersede each other. Arrival order has no authority.
use super::history::index::HistorySource;
use super::{NativeInterval, invalid};
use chrono::{DateTime, FixedOffset};
use culprit_model::{Counter, Result, TelemetryInterval, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{CollectedWindowGap, CollectedWindowSupersession, DiagnosticCaptureRef, TelemetryRange};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

#[derive(Default)]
pub(super) struct WindowSelection {
    pub selected: Vec<usize>,
    pub superseded: Vec<CollectedWindowSupersession>,
    pub gaps: Vec<CollectedWindowGap>,
}

/// Use authenticated publication metadata to avoid downloading every successive
/// enrichment of an hour. Only the same comparable revisions that the full
/// window resolver would discard may be skipped. Selected rows still require
/// the usual membership, payload and interval proofs.
pub fn history_supersessions<'a, D: HistorySource>(
    requested: &culprit_protocol::PublishedResourceWindow,
    originals: impl ExactSizeIterator<Item = (&'a DiagnosticCaptureRef, &'a D::Source)>,
    check: &dyn Fn() -> Result<()>,
) -> Result<Vec<CollectedWindowSupersession>>
where
    D::Source: 'a,
{
    let bounds = requested.bounds().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    if originals.len() > culprit_protocol::MAX_COLLECTED_WINDOW_INPUTS {
        return Err(DeliveryProblem::Capacity.error());
    }
    let mut candidates = Candidates::default();
    for (index, (receipt, source)) in originals.enumerate() {
        check()?;
        let history = D::query_source(source)?.ok_or_else(|| locate_error!(invalid()))?;
        let interval = NativeInterval { captured: D::captured_range(source)?, qualified: history.qualified() };
        candidates.include(index, receipt, true, Some(interval), &bounds)?;
    }
    Ok(candidates.select(check)?.superseded)
}

#[derive(Default)]
pub(super) struct Candidates<'a> {
    seen: BTreeMap<&'a str, &'a DiagnosticCaptureRef>,
    intervals: BTreeMap<Vec<u8>, Vec<Candidate<'a>>>,
    output: WindowSelection,
}

struct Candidate<'a> {
    index: usize,
    original: &'a DiagnosticCaptureRef,
    interval: TelemetryInterval,
    outbox: &'a str,
    position: (Counter, Counter),
}

impl<'a> Candidates<'a> {
    pub(super) fn include(
        &mut self,
        index: usize,
        original: &'a DiagnosticCaptureRef,
        complete: bool,
        native: Option<NativeInterval>,
        bounds: &Range<DateTime<FixedOffset>>,
    ) -> Result<()> {
        if self.seen.insert(&original.capture.observation_id, original).is_some_and(|prior| prior != original) {
            return Err(DeliveryProblem::Conflict.error());
        }
        let Some(NativeInterval { captured, qualified }) = native else { return Ok(()) };
        if !original.is_valid() || captured.scope_id != original.source_scope_id {
            return Err(locate_error!(invalid()));
        }
        let TelemetryRange::NativeInterval { interval } = captured.range else {
            return Err(locate_error!(invalid()));
        };
        let from = super::time(&interval.from)?;
        let until = super::time(&interval.until)?;
        if from >= until || interval.native_id.is_empty() {
            return Err(locate_error!(invalid()));
        }
        if from >= bounds.end || until <= bounds.start {
            return Ok(());
        }
        if !qualified {
            self.output.gaps.push(CollectedWindowGap::UnqualifiedScope { original: original.clone() });
        }
        if !complete {
            self.output.gaps.push(CollectedWindowGap::IncompleteOriginal { original: original.clone() });
        }
        if from < bounds.start || until > bounds.end {
            self.output.gaps.push(CollectedWindowGap::NativeBoundaryExpanded { original: original.clone() });
        }
        // Keep the established wire ordering, including escaped native identifiers.
        let key = serde_json::to_vec(&(&captured.scope_id, &interval.native_id, (!qualified).then_some(original)))
            .map_err(|_| locate_error!(invalid()))?;
        let group = self.intervals.entry(key).or_default();
        if !group.iter().any(|prior| prior.original == original) {
            let revision = original.capture.revision.as_ref().ok_or_else(|| locate_error!(invalid()))?;
            group.push(Candidate {
                index,
                original,
                interval,
                outbox: &revision.outbox_id,
                position: (Counter::parse(&revision.owner_epoch)?, Counter::parse(&revision.sequence)?),
            });
        }
        Ok(())
    }

    pub(super) fn select(mut self, check: &dyn Fn() -> Result<()>) -> Result<WindowSelection> {
        for group in self.intervals.into_values() {
            check()?;
            self.output.select_revision(&group);
        }
        Ok(self.output)
    }
}

impl WindowSelection {
    fn select_revision(&mut self, group: &[Candidate<'_>]) {
        let Some(newest) = newest_comparable(group) else {
            self.gaps.push(CollectedWindowGap::AmbiguousRevision {
                originals: group.iter().map(|candidate| candidate.original.clone()).collect(),
            });
            self.selected.extend(group.iter().map(|candidate| candidate.index));
            return;
        };
        self.selected.push(newest.index);
        for previous in group.iter().filter(|previous| previous.index != newest.index) {
            self.superseded.push(CollectedWindowSupersession {
                previous: previous.original.clone(),
                selected: newest.original.clone(),
            });
        }
    }
}

fn newest_comparable<'group, 'receipt>(group: &'group [Candidate<'receipt>]) -> Option<&'group Candidate<'receipt>> {
    let first = group.first()?;
    let mut positions = BTreeSet::new();
    if group.iter().any(|candidate| {
        candidate.interval != first.interval
            || candidate.outbox != first.outbox
            || !positions.insert(candidate.position)
    }) {
        return None;
    }
    group.iter().max_by_key(|candidate| candidate.position)
}
