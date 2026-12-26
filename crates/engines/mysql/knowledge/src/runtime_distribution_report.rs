//! Report each admitted statement population separately. Native histograms stay in the evidence.
use culprit_check_kit::sections::SectionTitle;
use culprit_model::{
    Error, MeasurementScope, Metric, Result,
    coverage::{SourceOutcome, SourceState},
    format, key, locate_error, t,
    workload::{RuntimeQuantile, StatementRuntimeDistribution},
};
use culprit_mysql_portable::reports::{RuntimeDistributionExplanation, RuntimeDistributionReport};
use culprit_protocol::ObservedSample;
use std::collections::BTreeMap;

pub const REPORT_TITLE: SectionTitle = SectionTitle::new(key!("view.runtime_distributions.title"));
const MAX_OBSERVATIONS: usize = 256;
const MAX_SOURCES: usize = 128;

/// The envelope must agree with the exact source, identity and scope of its typed point.
pub struct RecordedDistribution<'a> {
    pub sample: ObservedSample<'a>,
    pub point: &'a StatementRuntimeDistribution,
}

impl RecordedDistribution<'_> {
    fn is_valid(&self) -> bool {
        self.sample.is_plain_at(self.point.scope)
            && self.point.scope == MeasurementScope::Database
            && self.sample.source.as_str() == self.point.distribution.source
            && self.point.key().is_ok_and(|key| key == self.sample.key)
    }
}

/// Admit every declaration, coordinate and population before producing any explanation.
pub fn explain(
    observations: &[RecordedDistribution<'_>],
    sources: &[SourceOutcome],
) -> Result<RuntimeDistributionReport> {
    if observations.len() > MAX_OBSERVATIONS || sources.is_empty() || sources.len() > MAX_SOURCES {
        return Err(locate_error!(invalid()));
    }
    let mut declared = BTreeMap::new();
    for source in sources {
        if declared.insert(source.source.as_str(), (source, false)).is_some() {
            return Err(locate_error!(invalid()));
        }
    }
    let mut points = BTreeMap::new();
    for row in observations {
        let (_, observed) = declared.get_mut(row.sample.source.as_str()).ok_or_else(|| locate_error!(invalid()))?;
        if !row.is_valid() || points.insert(row.sample.key, row.point).is_some() {
            return Err(locate_error!(invalid()));
        }
        *observed = true;
    }
    for (source, observed) in declared.values() {
        let consistent = match source.state {
            SourceState::Collected => *observed,
            SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => !*observed,
            SourceState::Partial => true,
        };
        if !consistent {
            return Err(locate_error!(invalid()));
        }
    }
    let sources: Vec<_> = declared.into_values().map(|(source, _)| source.clone()).collect();
    let entries = points.into_iter().map(|(key, point)| explanation(key, point)).collect::<Result<Vec<_>>>()?;
    let mut limitations = vec![
        t!("view.runtime_distributions.limit.population"),
        t!("view.runtime_distributions.limit.reset"),
        t!("view.runtime_distributions.limit.non_atomic"),
        t!("view.runtime_distributions.limit.identity"),
        t!("view.runtime_distributions.limit.monitoring"),
    ];
    if sources.iter().any(|source| source.state != SourceState::Collected && source.state != SourceState::Empty) {
        limitations.push(t!("view.runtime_distributions.limit.coverage"));
    }
    Ok(RuntimeDistributionReport {
        sources,
        title: REPORT_TITLE.display(),
        summary: if entries.is_empty() {
            t!("view.runtime_distributions.summary.empty")
        } else {
            t!(
                "view.runtime_distributions.summary.observed",
                n = entries.len(),
                count = format::count(entries.len() as f64)
            )
        },
        limitations,
        entries,
    })
}

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

fn explanation(key: &str, point: &StatementRuntimeDistribution) -> Result<RuntimeDistributionExplanation> {
    let distribution = &point.distribution;
    let mut metrics = Vec::new();
    for (quantile, sample, upper) in [
        (
            &distribution.p50,
            key!("view.runtime_distributions.metric.p50_sample"),
            key!("view.runtime_distributions.metric.p50_upper"),
        ),
        (
            &distribution.p95,
            key!("view.runtime_distributions.metric.p95_sample"),
            key!("view.runtime_distributions.metric.p95_upper"),
        ),
        (
            &distribution.p99,
            key!("view.runtime_distributions.metric.p99_sample"),
            key!("view.runtime_distributions.metric.p99_upper"),
        ),
    ] {
        if let Some(quantile) = quantile {
            let value = format::duration(quantile.upper_ms().ok_or_else(|| locate_error!(invalid()))?);
            let label = if matches!(quantile, RuntimeQuantile::SampleValue { .. }) { sample } else { upper };
            metrics.push(Metric::said_text(label, value));
        }
    }
    if let Some(samples) = distribution.population.sample_count() {
        metrics.push(Metric::said_text(key!("view.runtime_distributions.metric.samples"), samples.to_string()));
    }
    Ok(RuntimeDistributionExplanation {
        observation_key: key.to_owned(),
        identity: point.identity.clone(),
        observed_at: point.observed_at.as_str().to_owned(),
        reset: point.reset.clone(),
        title: t!("view.runtime_distributions.entry.title", statement = &point.identity.id),
        explanation: if distribution.is_usable() {
            t!("view.runtime_distributions.entry.observed", source = &distribution.source)
        } else {
            t!("view.runtime_distributions.entry.unavailable", source = &distribution.source)
        },
        metrics,
        investigation: t!("view.runtime_distributions.investigation"),
        verify: t!("view.runtime_distributions.verify"),
    })
}

#[cfg(test)]
pub(crate) mod tests;
