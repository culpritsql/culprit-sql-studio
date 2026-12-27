//! One rule for every check of the load before an optional read. A limit stops only the reads that add to what it
//! measures, and a number that nobody knows stops them all.
use crate::session::{ReadResult, SqlServerSession};
use culprit_model::{MeasuredLoad, error::PressureReading};
use culprit_protocol::{read_metrics::ReadLoads, recipes::ReadUse};

/// What the server says about one load, and from which value on that is too much.
pub(crate) struct Reading {
    pub load: MeasuredLoad,
    /// The source's own name for it.
    pub metric: &'static str,
    pub value: Option<f64>,
    pub limit: Limit,
}

#[derive(Clone, Copy)]
pub(crate) enum Limit {
    /// Culprit's own: reads wait at this value and above it.
    At(f64),
    /// The value is a flag of the server. If it's set, the server itself says that it has too little.
    Reported,
}

impl Reading {
    fn is_at_its_limit(&self) -> bool {
        self.value.is_none_or(|value| match self.limit {
            Limit::At(limit) => value >= limit,
            Limit::Reported => value > 0.0,
        })
    }

    fn pressure(&self, sample_age_seconds: u32) -> PressureReading {
        PressureReading {
            scope: self.load.scope,
            resource: self.value.map(|_| self.load.resource),
            metric: Some(self.metric.to_owned()),
            value: self.value,
            limit: match self.limit {
                Limit::At(limit) => Some(limit),
                Limit::Reported => None,
            },
            sample_age_seconds: Some(sample_age_seconds),
        }
    }
}

/// Keep the reason this read stopped separate from all the shortages the check observed.
pub(crate) struct Decision {
    measured: ReadLoads,
    refused_by: Option<PressureReading>,
}

impl Decision {
    pub(crate) fn missing(sample: PressureReading) -> Self {
        Self { measured: ReadLoads::default(), refused_by: Some(sample) }
    }

    /// The source can report additional shortages even when it refuses this read. Only a
    /// successful check may say that any load had room.
    pub(crate) fn report_to(self, reader: &mut impl SqlServerSession) -> ReadResult<()> {
        reader.measured_loads(self.measured);
        match self.refused_by {
            Some(pressure) => Err(pressure.refusal().into()),
            None => Ok(()),
        }
    }
}

pub(crate) fn check(uses: ReadUse, readings: &[Reading], sample_age_seconds: u32) -> Decision {
    let unknown = readings.iter().find(|reading| reading.value.is_none());
    let mut measured = ReadLoads::default();
    for reading in readings.iter().filter(|reading| reading.value.is_some() && reading.is_at_its_limit()) {
        if !measured.high.iter().any(|high| high.load() == Some(reading.load)) {
            measured.high.push(reading.pressure(sample_age_seconds));
        }
    }
    let refused_by = unknown.map(|missing| missing.pressure(sample_age_seconds)).or_else(|| {
        measured.high.iter().find(|high| high.resource.is_some_and(|resource| uses.adds_to(resource))).cloned()
    });
    if refused_by.is_none() {
        for reading in readings {
            let full = measured.high.iter().any(|high| high.load() == Some(reading.load));
            if !full && !measured.passed.contains(&reading.load) {
                measured.passed.push(reading.load);
            }
        }
    }
    Decision { measured, refused_by }
}

#[cfg(test)]
mod tests;
