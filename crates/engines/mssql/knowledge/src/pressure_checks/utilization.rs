//! The native sampling clock, accounting and thresholds are shared by tier findings and health gauges.

use culprit_check_kit::evidence::{LIMIT_REACHED_PERCENT, limit_is_measured};
use culprit_model::{
    MeasurementScope, Severity,
    cause::CauseSubject,
    ledger::LimitsInUse,
    resources::{
        DataIoAccounting, ResourceLimitBasis, ResourceMetricSample, ResourceSample, ResourceUnit, TimeAtLimit,
    },
};
use culprit_protocol::saved_scan::SampledUse;

pub mod signals;

const SAMPLE_SECONDS: i64 = 15;
const WATCH_SHARE: f64 = 0.1;
const HIGH_SHARE: f64 = 0.3;
const EDGE_TOLERANCE: i64 = 2 * SAMPLE_SECONDS;

/// A resource Azure caps per tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Resource {
    LogWrite,
    Cpu,
    DataFileIo,
    ComputeLocalSsdIo,
    Workers,
}

impl Resource {
    /// In the order in which findings name them.
    pub(super) const ALL: [Self; 5] =
        [Self::LogWrite, Self::Cpu, Self::DataFileIo, Self::ComputeLocalSsdIo, Self::Workers];

    /// Names its finding and its limit.
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::LogWrite => "log-write",
            Self::Cpu => "cpu",
            Self::DataFileIo | Self::ComputeLocalSsdIo => "data-io",
            Self::Workers => "workers",
        }
    }

    pub(super) fn limit(self) -> CauseSubject {
        let of = match self {
            Self::DataFileIo => Some("data-files"),
            Self::ComputeLocalSsdIo => Some("local-ssd"),
            Self::LogWrite | Self::Cpu | Self::Workers => None,
        };
        CauseSubject::Limit { limit: self.key().into(), of: of.map(Into::into) }
    }
}

/// What one sample of a saved history says about the limits. A database's history also has numbers about the server
/// under it. Those count only in a history of the server itself.
pub fn limits_in_use(sample: SampledUse<'_>) -> Option<LimitsInUse> {
    use MeasurementScope::{Database, Pool, Server};
    let of = |scope, basis| {
        let is_share = move |metric: &&ResourceMetricSample| {
            (metric.scope, metric.limit_basis, metric.unit) == (scope, basis, ResourceUnit::Percent)
        };
        sample.metrics.iter().filter(is_share).collect::<Vec<_>>()
    };
    let shares = [
        of(Database, ResourceLimitBasis::DatabaseLimit),
        of(Pool, ResourceLimitBasis::PoolLimit),
        of(Server, ResourceLimitBasis::InstanceLimit),
    ];
    let shares = shares.into_iter().find(|shares| !shares.is_empty())?;
    let used: Vec<_> = shares
        .iter()
        .filter_map(|metric| {
            // A pool's columns have other names than a database's.
            let dimension = match metric.key.as_str() {
                "cpu" => Dimension::Cpu,
                "data-io" | "data_io" => Dimension::DataIo,
                "log-write" | "log_write" => Dimension::LogWrite,
                "workers" => Dimension::Workers,
                _ => return None,
            };
            let resource = dimension.resource(Some(sample.accounting))?;
            Some((resource.limit(), metric.value.filter(|value| PERCENT.contains(value))?))
        })
        .collect();
    let size = sample.metrics.iter().filter(|metric| {
        metric.limit_basis == ResourceLimitBasis::Absolute
            && matches!(metric.unit, ResourceUnit::Cores | ResourceUnit::DatabaseTransactionUnits)
    });
    let size = size.filter_map(|metric| Some(format!("{}={}", metric.key, metric.value?)));
    (!used.is_empty()).then(|| LimitsInUse {
        size: size.collect::<Vec<_>>().join(","),
        seconds: shares.iter().find_map(|metric| metric.period_ms).map(|period| period / 1_000),
        used,
    })
}

const PERCENT: std::ops::RangeInclusive<f64> = 0.0..=100.0;

#[derive(Clone, Copy)]
pub(super) enum Dimension {
    Cpu,
    DataIo,
    LogWrite,
    Workers,
    Memory,
}

impl Dimension {
    /// Allocation and unclassified I/O remain useful measurements without a verdict.
    pub(super) fn resource(self, accounting: Option<DataIoAccounting>) -> Option<Resource> {
        match self {
            Self::Cpu => Some(Resource::Cpu),
            Self::LogWrite => Some(Resource::LogWrite),
            Self::Workers => Some(Resource::Workers),
            Self::Memory => None,
            Self::DataIo => match accounting? {
                DataIoAccounting::DataFiles => Some(Resource::DataFileIo),
                DataIoAccounting::ComputeLocalSsd => Some(Resource::ComputeLocalSsdIo),
                DataIoAccounting::Unknown => None,
            },
        }
    }

    fn value<M>(self, sample: &ResourceSample<M>) -> Option<f64> {
        let value = match self {
            Self::Cpu => sample.cpu_pct,
            Self::DataIo => sample.data_io_pct,
            Self::LogWrite => sample.log_write_pct,
            Self::Workers => sample.workers_pct,
            Self::Memory => sample.memory_pct,
        }?;
        PERCENT.contains(&value).then_some(value)
    }

    /// Require both half an hour of distinct samples and sufficient density within the observed period.
    pub(super) fn measure<M>(self, samples: &[ResourceSample<M>]) -> Option<ResourceUsage> {
        let mut values: Vec<_> = samples
            .iter()
            .filter_map(|sample| {
                let value = self.value(sample)?;
                let at = culprit_model::format::epoch_seconds(&sample.at)?.floor() as i64;
                Some((at, value))
            })
            .collect();
        values.sort_by_key(|(at, _)| *at);
        values.dedup_by_key(|(at, _)| *at);
        let first = values.first()?.0;
        let last = values.last()?.0;
        let seconds = (last - first + SAMPLE_SECONDS) as f64;
        let n = values.len() as f64;
        let observed = n * SAMPLE_SECONDS as f64;
        Some(ResourceUsage {
            first,
            last,
            average: values.iter().map(|(_, v)| v).sum::<f64>() / n,
            reached: LimitReached {
                peak: values.iter().map(|(_, v)| *v).fold(0.0, f64::max),
                at_limit: values.iter().filter(|(_, v)| *v >= LIMIT_REACHED_PERCENT).count() as f64 / n,
                hours: seconds / 3600.0,
                measured: limit_is_measured(observed, seconds),
            },
        })
    }
}

impl From<&TimeAtLimit> for LimitReached {
    fn from(time: &TimeAtLimit) -> Self {
        Self {
            peak: time.highest_percent,
            at_limit: if time.measured_seconds > 0.0 { time.reached_seconds / time.measured_seconds } else { 0.0 },
            hours: time.span_seconds / 3600.0,
            measured: limit_is_measured(time.measured_seconds, time.span_seconds),
        }
    }
}

pub(super) struct ResourceUsage {
    first: i64,
    last: i64,
    average: f64,
    pub(super) reached: LimitReached,
}

/// How often a limit was reached, from the samples of one read or from several captures.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct LimitReached {
    /// The highest sample, in percent of the limit.
    pub(super) peak: f64,
    /// The share of the measured time at 95% of the limit or more.
    pub(super) at_limit: f64,
    pub(super) hours: f64,
    measured: bool,
}

impl LimitReached {
    pub(super) fn alert(&self) -> Option<Severity> {
        if !self.measured || self.at_limit < WATCH_SHARE {
            None
        } else if self.at_limit >= HIGH_SHARE {
            Some(Severity::High)
        } else {
            Some(Severity::Medium)
        }
    }
}

impl ResourceUsage {
    fn covers_selection(&self, selected: Option<u32>, taken_at: &str) -> bool {
        selected.zip(culprit_model::format::epoch_seconds(taken_at)).is_some_and(|(minutes, end)| {
            let end = end.floor() as i64;
            self.first <= end - i64::from(minutes) * 60 + EDGE_TOLERANCE && self.last >= end - EDGE_TOLERANCE
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This many samples of a busy processor, one every `apart` seconds.
    fn busy(samples: i64, apart: i64) -> ResourceUsage {
        let samples: Vec<_> = (0..samples)
            .map(|position| ResourceSample {
                measurement: (),
                data_io_accounting: DataIoAccounting::Unknown,
                at: culprit_model::format::iso_from_epoch((1_791_720_000 + position * apart) as f64),
                cpu_pct: Some(99.0),
                data_io_pct: None,
                log_write_pct: None,
                memory_pct: None,
                workers_pct: None,
            })
            .collect();
        Dimension::Cpu.measure(&samples).unwrap()
    }

    #[test]
    fn half_an_hour_of_dense_samples_measures_a_resource() {
        assert!(busy(120, 15).reached.measured);
        assert!(!busy(119, 15).reached.measured, "less than half an hour");
        assert!(!busy(101, 18).reached.measured, "half an hour with samples missing");
        assert!(!busy(120, 1).reached.measured, "two minutes sampled every second");
        assert!(!busy(120, 30).reached.measured, "every second sample is missing");
    }

    fn share(key: &str, scope: MeasurementScope, basis: ResourceLimitBasis, value: f64) -> ResourceMetricSample {
        ResourceMetricSample {
            key: key.into(),
            unit: ResourceUnit::Percent,
            scope,
            statistic: culprit_model::resources::ResourceStatistic::Mean,
            period_ms: Some(15_000),
            limit_basis: basis,
            value: Some(value),
        }
    }

    fn used(accounting: DataIoAccounting, metrics: &[ResourceMetricSample]) -> Vec<(CauseSubject, f64)> {
        limits_in_use(SampledUse { accounting, metrics }).map(|limits| limits.used).unwrap_or_default()
    }

    #[test]
    fn a_history_counts_the_limits_of_what_it_is_about() {
        use MeasurementScope::{Database, Pool, Server};
        use ResourceLimitBasis::{Absolute, DatabaseLimit, InstanceLimit, PoolLimit};
        let mut sample = vec![
            share("cpu", Database, DatabaseLimit, 10.0),
            share("data-io", Database, DatabaseLimit, 20.0),
            share("memory", Database, DatabaseLimit, 97.0),
            share("workers", Database, DatabaseLimit, 101.0),
            share("cpu", Server, InstanceLimit, 99.0),
        ];
        let cpu = |value| (Resource::Cpu.limit(), value);
        assert_eq!(used(DataIoAccounting::Unknown, &sample), [cpu(10.0)]);
        let with_io = [cpu(10.0), (Resource::DataFileIo.limit(), 20.0)];
        assert_eq!(used(DataIoAccounting::DataFiles, &sample), with_io);
        let on_ssd = used(DataIoAccounting::ComputeLocalSsd, &sample);
        assert_ne!(on_ssd, with_io, "the two limits aren't the same one");

        let pool = [share("log_write", Pool, PoolLimit, 30.0), share("instance_cpu", Server, InstanceLimit, 99.0)];
        assert_eq!(used(DataIoAccounting::Unknown, &pool), [(Resource::LogWrite.limit(), 30.0)]);
        assert_eq!(used(DataIoAccounting::Unknown, &[share("cpu", Server, InstanceLimit, 40.0)]), [cpu(40.0)]);
        assert!(used(DataIoAccounting::Unknown, &[share("memory", Database, DatabaseLimit, 97.0)]).is_empty());

        let cores = ResourceMetricSample {
            unit: ResourceUnit::Cores,
            period_ms: None,
            ..share("cpu-limit", Database, Absolute, 4.0)
        };
        sample.push(cores);
        let limits = limits_in_use(SampledUse { accounting: DataIoAccounting::Unknown, metrics: &sample }).unwrap();
        assert_eq!((limits.size.as_str(), limits.seconds), ("cpu-limit=4", Some(15)));
    }
}
