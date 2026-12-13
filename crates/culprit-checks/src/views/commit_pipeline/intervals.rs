//! Compare complete nearest captures before admitting any counter delta.
use super::{CommitPipelineReport, MAX_COMMIT_PIPELINE_FACTS};
use culprit_model::{
    coverage::StateSourceCoverage,
    error::Result,
    native_counters::{NativeCounterSample, NativeCounterSet},
    time::canonical_time,
};
use culprit_protocol::reports::commit_pipeline::{
    CommitPipelineCounterKind, CommitPipelineIntervalGap, CommitPipelineIntervalIssue,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};
use std::collections::{BTreeMap, BTreeSet};

mod compare;
mod points;
mod values;
mod words;
pub(super) use words::render;

/// Delay endpoint selection until every relevant source has been validated.
#[derive(Default)]
pub struct CounterFrames<'a> {
    frames: Vec<Frame<'a>>,
}

struct Counter<'a> {
    kind: CommitPipelineCounterKind,
    sample: &'a NativeCounterSample,
}
struct Point<'a> {
    reference: &'a DiagnosticEvidenceRef,
    set: &'a NativeCounterSet,
    values: Vec<Counter<'a>>,
}
struct Frame<'a> {
    capture: &'a DiagnosticCaptureRef,
    read_complete: bool,
    context: Option<NativeReadContext>,
    observed_from: &'a str,
    observed_until: &'a str,
    coverage: &'a StateSourceCoverage,
    points: Vec<Point<'a>>,
    key: String,
}

impl CounterFrames<'_> {
    pub fn finish(self, report: &mut CommitPipelineReport<impl Sized>) -> Result<()> {
        if report.stage.is_none() {
            return Ok(());
        }
        let mut frames = self.frames;
        let relevant = frames
            .iter()
            .filter(|frame| frame.points.iter().any(|point| !point.values.is_empty()))
            .map(|frame| frame.key.clone())
            .collect::<BTreeSet<_>>();
        frames.retain(|frame| relevant.contains(&frame.key));
        if frames.len() > MAX_COMMIT_PIPELINE_FACTS {
            report.facts_limited = true;
        }
        if report.facts_limited {
            gap(report, None, None, None, CommitPipelineIntervalIssue::PresentationLimited);
            return Ok(());
        }
        if frames.is_empty() && report.interval_gaps.is_empty() {
            gap(report, None, None, None, CommitPipelineIntervalIssue::MissingEndpoint);
        }
        let mut groups = BTreeMap::<String, Vec<Frame<'_>>>::new();
        for frame in frames {
            groups.entry(frame.key.clone()).or_default().push(frame);
        }
        for group in groups.into_values() {
            if report.intervals.len() == MAX_COMMIT_PIPELINE_FACTS {
                gap(report, None, None, None, CommitPipelineIntervalIssue::PresentationLimited);
                report.facts_limited = true;
                break;
            }
            compare::append(&group, report)?;
        }
        Ok(())
    }
}

fn instant(value: &str) -> Option<String> {
    canonical_time(value).ok()
}
fn gap(
    report: &mut CommitPipelineReport<impl Sized>,
    before: Option<&DiagnosticEvidenceRef>,
    after: Option<&DiagnosticEvidenceRef>,
    counter: Option<CommitPipelineCounterKind>,
    reason: CommitPipelineIntervalIssue,
) {
    admit_gap(
        report,
        CommitPipelineIntervalGap {
            before_capture: before.map(DiagnosticEvidenceRef::capture_ref),
            after_capture: after.map(DiagnosticEvidenceRef::capture_ref),
            before: before.cloned(),
            after: after.cloned(),
            counter,
            reason,
        },
    );
}
fn frame_gap(
    report: &mut CommitPipelineReport<impl Sized>,
    before: Option<&Frame<'_>>,
    after: Option<&Frame<'_>>,
    reason: CommitPipelineIntervalIssue,
) {
    admit_gap(
        report,
        CommitPipelineIntervalGap {
            before_capture: before.map(|frame| frame.capture.clone()),
            after_capture: after.map(|frame| frame.capture.clone()),
            before: None,
            after: None,
            counter: None,
            reason,
        },
    );
}
fn admit_gap(report: &mut CommitPipelineReport<impl Sized>, entry: CommitPipelineIntervalGap) {
    if report.interval_gaps.len() < MAX_COMMIT_PIPELINE_FACTS {
        if !report.interval_gaps.contains(&entry) {
            report.interval_gaps.push(entry);
        }
    } else {
        report.facts_limited = true;
    }
}
