//! Observe the native population once. Current point facts and the interval companion use identical meanings.
use super::super::{Capture, OperationalSample, admit, invalid};
use super::{Counter, CounterFrames, Frame, Point, gap};
use culprit_model::{
    Result, locate_error,
    native_counters::{NativeCounterSample, NativeCounterSet},
    time::ResetMarker,
};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::reports::commit_pipeline::{
    CommitPipelineCounter, CommitPipelineCounterKind, CommitPipelineInterval, CommitPipelineIntervalIssue,
    CommitPipelineOriginal, CommitPipelineReport,
};
use std::collections::BTreeMap;

impl<'a> CounterFrames<'a> {
    /// A changed or missing native owner excludes point facts but must still reach endpoint selection.
    pub fn observe<Sample: OperationalSample + 'a>(
        &mut self,
        capture: &Capture<'a>,
        rows: impl IntoIterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a str, &'a Sample)>>,
        classify: impl Fn(&str, &NativeCounterSet, &NativeCounterSample) -> Option<CommitPipelineCounterKind>,
        report: &mut CommitPipelineReport<Sample::Fact>,
    ) -> Result<()> {
        let context = capture.admitted_context(&report.context);
        let mut sources = BTreeMap::new();
        for coverage in capture.sources {
            if sources.insert(coverage.source.as_str(), (coverage, Vec::new(), Vec::new())).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        for row in rows {
            let (reference, source, body) = row?;
            let (coverage, points, files) = sources.get_mut(source).ok_or_else(|| locate_error!(invalid()))?;
            let origin = || {
                context.map(|context| CommitPipelineOriginal {
                    reference: reference.clone(),
                    context: context.clone(),
                    source_state: coverage.state,
                    complete_source_scope: coverage.complete_scope,
                    read_complete: capture.read_complete,
                })
            };
            if let Some(set) = body.counters() {
                let values = set
                    .counters
                    .iter()
                    .filter_map(|sample| classify(source, set, sample).map(|kind| Counter { kind, sample }))
                    .collect::<Vec<_>>();
                if !values.is_empty()
                    && let Some(origin) = origin()
                {
                    let facts = values
                        .iter()
                        .map(|value| CommitPipelineCounter { kind: value.kind, sample: value.sample.clone() })
                        .collect();
                    admit(report, Sample::counter_fact(origin, facts));
                }
                if report.stage.is_some() {
                    points.push(Point { reference, set, values });
                }
            } else {
                if let Some(fact) = origin().and_then(|origin| body.native_fact(origin)) {
                    admit(report, fact);
                }
                if let Some(reset) = body.file_reset() {
                    files.push((reference, reset));
                }
            }
        }
        if report.stage.is_none() {
            return Ok(());
        }
        for coverage in capture.sources {
            let (_, points, files) =
                sources.remove(coverage.source.as_str()).ok_or_else(|| locate_error!(invalid()))?;
            for (reference, reset) in files {
                // A file reset cannot establish file incarnation by itself.
                let reason = match reset {
                    ResetMarker::Unknown => CommitPipelineIntervalIssue::UnknownReset,
                    _ => CommitPipelineIntervalIssue::FileCounterIdentityUnavailable,
                };
                gap(report, None, Some(reference), None, reason);
            }
            self.frames.push(Frame {
                capture: capture.original,
                read_complete: capture.read_complete,
                context: capture.context.clone(),
                observed_from: capture.observed_from,
                observed_until: capture.observed_until,
                coverage,
                points,
                key: CommitPipelineInterval::source_key(capture.target, capture.source, &coverage.source)?,
            });
        }
        Ok(())
    }
}
