//! Open native operational and replication unions against validated original receipts.
use super::{
    ActivityFrameEvidence, CommitPipelineFact, CommitPipelineReport, Inputs, NativeProjection, ReplicationObservation,
    invalid,
};
use culprit_checks::views::commit_pipeline::{
    Capture, CounterFrames, OperationalSample, admit, examine, record_increases,
};
use culprit_evidence::original_projection::commit_pipeline::{CommitSnapshot, SnapshotRows};
use culprit_model::{Result, locate_error, native_counters::NativeCounterSet, time::ResetMarker};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext,
    reports::commit_pipeline::{CommitPipelineCounter, CommitPipelineOriginal},
};

struct ScopedObservation<'a> {
    samples: &'static dyn crate::NativeCommitPipeline,
    body: &'a crate::ObservationBody,
}

impl<'a> OperationalSample<'a> for ScopedObservation<'a> {
    type Fact = CommitPipelineFact;

    fn counters(&self) -> Option<&'a NativeCounterSet> {
        match self.body {
            crate::ObservationBody::CounterSet(set) => Some(set),
            _ => None,
        }
    }

    fn file_reset(&self) -> Option<&'a ResetMarker> {
        self.body.log_file_reset()
    }

    fn counter_fact(original: CommitPipelineOriginal, values: Vec<CommitPipelineCounter>) -> Self::Fact {
        CommitPipelineFact::Counters { original, values }
    }

    fn native_fact(&self, original: CommitPipelineOriginal) -> Option<Self::Fact> {
        match self.body {
            crate::ObservationBody::OperationalSpace(point) if self.samples.is_log_space(point) => {
                Some(CommitPipelineFact::Allocation { original, point: Box::new(point.clone()) })
            }
            crate::ObservationBody::Engine(fact) => fact.commit_observation(original),
            _ => None,
        }
    }
}

pub(super) fn observe(
    inputs: &Inputs<'_>,
    activity: &ActivityFrameEvidence<'_>,
    report: &mut CommitPipelineReport,
    policy: &super::CommitPolicy,
) -> Result<()> {
    let mut samples = policy.samples.log_increases(&report.context, &report.observed_at);
    let mut frames = CounterFrames::default();
    let primary = inputs.primary();
    examine(report, &primary.source().target, primary.records().len())?;
    for CommitSnapshot { original, rows } in inputs.snapshots() {
        let source = original.source();
        if !examine(report, &source.target, original.records().len())? {
            continue;
        }
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let capture = Capture {
            original: original.original(),
            source: &source.source,
            target: &source.target,
            context: source.source_read_context().ok(),
            read_complete: original.is_read_complete(),
            sources: &header.sources,
            observed_from: &header.observed_from,
            observed_until: &header.observed_until,
        };
        capture.record_coverage(report);
        let context = capture.admitted_context(&report.context);
        match rows {
            SnapshotRows::Replication(points) => {
                if let Some(context) = context {
                    replica(original, points.entries(), context, report)?;
                }
            }
            SnapshotRows::Operational(points) => {
                if context.is_none() && report.stage.is_none() {
                    continue;
                }
                frames.observe(
                    &capture,
                    points.iter().map(|(receipt, point)| {
                        (
                            receipt,
                            point.source.as_str(),
                            ScopedObservation { samples: policy.samples, body: &point.body },
                        )
                    }),
                    |source, set, sample| policy.waits.commit_counter(source, set, sample),
                    report,
                )?;
                if let (Some(samples), Some(context)) = (&mut samples, context) {
                    samples.observe_capture(
                        original.original(),
                        context,
                        original.is_read_complete(),
                        original,
                        points,
                    )?;
                }
            }
        }
    }
    if let Some(samples) = samples {
        record_increases(report, samples.finish(activity)?);
    }
    frames.finish(report)
}

fn replica(
    original: &NativeProjection<'_>,
    points: &[(&ReplicationObservation, DiagnosticEvidenceRef)],
    context: &NativeReadContext,
    report: &mut CommitPipelineReport,
) -> Result<()> {
    let source = original.source();
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let interpreted = super::super::replication::explain_original(
        source,
        points.iter().map(|(point, _)| *point),
        original.is_read_complete(),
    )?;
    for entry in interpreted.entries {
        let (_, receipt) = points
            .iter()
            .find(|(point, _)| {
                point.source == entry.reference.source && point.fact.key() == entry.reference.observation_key
            })
            .ok_or_else(|| locate_error!(invalid()))?;
        let coverage = snapshot
            .sources
            .iter()
            .find(|source| source.source == entry.reference.source)
            .ok_or_else(|| locate_error!(invalid()))?;
        admit(
            report,
            CommitPipelineFact::Replica {
                original: CommitPipelineOriginal {
                    reference: receipt.clone(),
                    context: context.clone(),
                    source_state: coverage.state,
                    complete_source_scope: coverage.complete_scope,
                    read_complete: original.is_read_complete(),
                },
                entry: Box::new(entry),
            },
        );
    }
    report.facts_limited |= interpreted.entries_limited;
    Ok(())
}
