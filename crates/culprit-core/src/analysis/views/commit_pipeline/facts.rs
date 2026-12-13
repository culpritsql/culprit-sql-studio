//! Open native operational and replication unions against validated original receipts.
use super::{
    CommitPipelineFact, CommitPipelineReport, Original, ReplicationSnapshot, SnapshotDataset, TelemetryRecord, invalid,
};
use culprit_checks::views::commit_pipeline::{Capture, CounterFrames, OperationalSample, admit, examine};
use culprit_model::{Result, locate_error, native_counters::NativeCounterSet, time::ResetMarker};
use culprit_protocol::{
    NativeReadContext, TelemetryStream,
    reports::commit_pipeline::{CommitPipelineCounter, CommitPipelineOriginal},
};

impl OperationalSample for crate::ObservationBody {
    type Fact = CommitPipelineFact;

    fn counters(&self) -> Option<&NativeCounterSet> {
        match self {
            Self::CounterSet(set) => Some(set),
            _ => None,
        }
    }

    fn file_reset(&self) -> Option<&ResetMarker> {
        self.log_file_reset()
    }

    fn counter_fact(original: CommitPipelineOriginal, values: Vec<CommitPipelineCounter>) -> Self::Fact {
        CommitPipelineFact::Counters { original, values }
    }

    fn native_fact(&self, original: CommitPipelineOriginal) -> Option<Self::Fact> {
        match self {
            Self::OperationalSpace(point) if culprit_mssql::commit_evidence::is_log_space(point) => {
                Some(CommitPipelineFact::Allocation { original, point: Box::new(point.clone()) })
            }
            Self::Engine(fact) => fact.commit_observation(original),
            _ => None,
        }
    }
}

pub(super) fn observe<'a>(
    originals: &'a [Original<'a>],
    report: &mut CommitPipelineReport,
    id: culprit_model::ResolvedEngine,
) -> Result<CounterFrames<'a>> {
    let owner = crate::native_spec(id);
    let mut samples = culprit_mssql::commit_evidence::increases::LogSamples::new(&report.context, &report.observed_at);
    let mut frames = CounterFrames::default();
    for original in originals {
        if !examine(report, &original.source.target, original.rows.len())? {
            continue;
        }
        let Some(header) = original.source.observation.snapshot() else { continue };
        let capture = Capture {
            original: original.original,
            source: &original.source.source,
            target: &original.source.target,
            context: original.context().ok(),
            read_complete: original.read_complete,
            sources: &header.sources,
            observed_from: &header.observed_from,
            observed_until: &header.observed_until,
        };
        capture.record_coverage(report);
        let context = capture.admitted_context(&report.context);
        if header.dataset == SnapshotDataset::Replication {
            if let Some(context) = context {
                replica(original, context, report)?;
            }
        } else if header.dataset.stream() == TelemetryStream::OperationalSamples
            && (context.is_some() || report.stage.is_some())
        {
            // Validate native scope and completeness once. Original::validate already checked every supplied
            // reference against the exact canonical body, including ordinal, scope and digest.
            let read = original.operational()?;
            let rows = original.rows.iter().map(|row| match row.record {
                TelemetryRecord::Operational(point) => Ok((&row.reference, point.source.as_str(), &point.body)),
                _ => Err(locate_error!(invalid())),
            });
            frames.observe(
                &capture,
                rows,
                |source, set, sample| owner.waits().rules.commit_counter(source, set, sample),
                report,
            )?;
            if let (Some(samples), Some(context)) = (&mut samples, context)
                && let Some(capture) = samples.capture(original.original, context, original.read_complete)
            {
                super::increases::record(capture, original, read)?;
            }
        }
    }
    if let Some(samples) = samples {
        super::increases::append(originals, report, &samples)?;
    }
    Ok(frames)
}

fn replica(original: &Original<'_>, context: &NativeReadContext, report: &mut CommitPipelineReport) -> Result<()> {
    let observations = original
        .rows
        .iter()
        .map(|row| match row.record {
            TelemetryRecord::Replication(point) => Ok(point.clone()),
            _ => Err(locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = ReplicationSnapshot::from_source(original.source, observations)?;
    let interpreted = super::super::replication::explain(&snapshot, original.read_complete)?;
    for entry in interpreted.entries {
        let row = original
            .rows
            .iter()
            .find(|row| {
                matches!(
                    row.record,
                    TelemetryRecord::Replication(point)
                        if point.source == entry.reference.source && point.fact.key() == entry.reference.observation_key
                )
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
                    reference: row.reference.clone(),
                    context: context.clone(),
                    source_state: coverage.state,
                    complete_source_scope: coverage.complete_scope,
                    read_complete: original.read_complete,
                },
                entry: Box::new(entry),
            },
        );
    }
    report.facts_limited |= interpreted.entries_limited;
    Ok(())
}
