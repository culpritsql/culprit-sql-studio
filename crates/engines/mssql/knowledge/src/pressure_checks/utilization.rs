//! The native sampling clock, accounting and thresholds are shared by tier findings and health gauges.

use culprit_check_kit::evidence::LIMIT_REACHED_PERCENT;
use culprit_model::Severity;
use culprit_model::resources::{DataIoAccounting, ResourceSample};

pub mod signals;

const SAMPLE_SECONDS: i64 = 15;
const MIN_SECONDS: i64 = 30 * 60;
const MIN_COVERAGE: f64 = 0.8;
const WATCH_SHARE: f64 = 0.1;
const HIGH_SHARE: f64 = 0.3;
const EDGE_TOLERANCE: i64 = 2 * SAMPLE_SECONDS;

/// A resource Azure caps per tier.
#[derive(Clone, Copy)]
pub(super) enum Resource {
    LogWrite,
    Cpu,
    DataFileIo,
    ComputeLocalSsdIo,
    Workers,
}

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
        (0.0..=100.0).contains(&value).then_some(value)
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
            peak: values.iter().map(|(_, v)| *v).fold(0.0, f64::max),
            at_limit: values.iter().filter(|(_, v)| *v >= LIMIT_REACHED_PERCENT).count() as f64 / n,
            hours: seconds / 3600.0,
            measured: observed >= MIN_SECONDS as f64
                && seconds >= MIN_SECONDS as f64
                && observed / seconds >= MIN_COVERAGE,
        })
    }
}

pub(super) struct ResourceUsage {
    first: i64,
    last: i64,
    average: f64,
    pub(super) peak: f64,
    pub(super) at_limit: f64,
    pub(super) hours: f64,
    measured: bool,
}

impl ResourceUsage {
    pub(super) fn alert(&self) -> Option<Severity> {
        if !self.measured || self.at_limit < WATCH_SHARE {
            None
        } else if self.at_limit >= HIGH_SHARE {
            Some(Severity::High)
        } else {
            Some(Severity::Medium)
        }
    }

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
        assert!(busy(120, 15).measured);
        assert!(!busy(119, 15).measured, "less than half an hour");
        assert!(!busy(101, 18).measured, "half an hour with samples missing");
        assert!(!busy(120, 1).measured, "two minutes sampled every second");
        assert!(!busy(120, 30).measured, "every second sample is missing");
    }
}
