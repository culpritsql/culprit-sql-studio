use super::*;
use culprit_model::{
    SourceId, UtcInstant,
    identity::NativeIdentity,
    time::ResetMarker,
    workload::{
        DistributionPopulation, RuntimeDistribution, RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket,
    },
};
use culprit_protocol::ObservedSourceId;

pub(crate) fn population(source: &str, histogram: bool) -> StatementRuntimeDistribution {
    let distribution = if histogram {
        RuntimeDistribution::native_histogram(
            source,
            vec![RuntimeHistogramBucket {
                lower: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(0) },
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(u64::MAX) },
                samples: culprit_model::Counter::new(9007199254740993),
            }],
        )
    } else {
        RuntimeDistribution {
            source: source.into(),
            origin: RuntimeDistributionOrigin::StatementSummary,
            population: DistributionPopulation::NativeCounters { sample_count: None },
            p50: None,
            p95: None,
            p99: Some(RuntimeQuantile::HistogramUpperBound {
                lower: None,
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(1) },
            }),
            histogram: vec![],
            issue: None,
        }
    };
    StatementRuntimeDistribution {
        identity: NativeIdentity::new("digest"),
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(if histogram { "2020-01-01T00:00:00.2Z" } else { "2020-01-01T00:00:00.1Z" })
            .unwrap(),
        reset: ResetMarker::Unknown,
        distribution,
    }
}

/// A population as it stands in a capture.
struct Row {
    source: ObservedSourceId,
    key: String,
    measured: MeasurementScope,
    point: StatementRuntimeDistribution,
}

fn row(source: &str, histogram: bool) -> Row {
    let point = population(source, histogram);
    Row { source: ObservedSourceId::new(source), key: point.key().unwrap(), measured: point.scope, point }
}

fn explained(rows: &[&Row], sources: &[SourceOutcome]) -> Result<RuntimeDistributionReport> {
    let recorded = rows.iter().map(|row| RecordedDistribution {
        sample: ObservedSample::plain(&row.source, &row.key, row.measured),
        point: &row.point,
    });
    explain(&recorded.collect::<Vec<_>>(), sources)
}

fn outcome(source: &str, state: SourceState) -> SourceOutcome {
    SourceOutcome { source: SourceId::parse(source).unwrap(), state, reason: None }
}

#[test]
fn independent_sources_remain_separate_and_exact_population_counts_do_not_borrow_summary_work() {
    let summary = row("summary", false);
    let histogram = row("histogram", true);
    let report = explained(
        &[&summary, &histogram],
        &[outcome("summary", SourceState::Partial), outcome("histogram", SourceState::Collected)],
    )
    .unwrap();
    assert_eq!(report.entries.len(), 2);
    let summary_entry = report.entries.iter().find(|entry| entry.observation_key == summary.key).unwrap();
    assert_eq!(summary_entry.metrics.len(), 1);
    let histogram_entry = report.entries.iter().find(|entry| entry.observation_key == histogram.key).unwrap();
    assert!(histogram_entry.metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993")));
    assert_ne!(summary_entry.observed_at, histogram_entry.observed_at);
    assert_eq!(report.sources.len(), 2);
    assert!(report.limitations.iter().any(|limitation| limitation.contains("independently")));
}

#[test]
fn empty_and_unavailable_sources_never_imply_a_healthy_distribution_or_parameter_cause() {
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::Partial] {
        let report = explained(&[], &[outcome("source", state)]).unwrap();
        assert!(report.entries.is_empty());
        assert_eq!(report.sources[0].state, state);
        assert!(report.summary.contains("does not establish"));
    }
}

#[test]
fn a_late_runtime_point_cannot_contradict_the_scope_of_its_recorded_envelope() {
    let first = row("summary", false);
    let mut second = row("histogram", true);
    let sources = [outcome("summary", SourceState::Collected), outcome("histogram", SourceState::Collected)];
    let report = explained(&[&first, &second], &sources).unwrap();
    assert_eq!(report.entries.len(), 2);
    second.measured = MeasurementScope::Server;
    for observations in [[&first, &second], [&second, &first]] {
        assert!(explained(&observations, &sources).is_err());
    }
}

#[test]
fn duplicate_unowned_or_undeclared_points_and_contradictory_coverage_are_rejected() {
    let row = row("source", true);
    assert!(explained(&[&row, &row], &[outcome("source", SourceState::Partial)]).is_err());
    assert!(explained(&[&row], &[outcome("other-source", SourceState::Partial)]).is_err());
    assert!(explained(&[&row], &[outcome("source", SourceState::Unavailable)]).is_err());
    assert!(explained(&[], &[outcome("source", SourceState::Collected)]).is_err());
    let mut unowned = row;
    unowned.point.scope = MeasurementScope::Server;
    unowned.measured = MeasurementScope::Server;
    unowned.key = unowned.point.key().unwrap();
    assert!(explained(&[&unowned], &[outcome("source", SourceState::Partial)]).is_err());
}
