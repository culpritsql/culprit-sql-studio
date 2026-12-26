//! One rule for every check of the load before an optional read. A limit stops only the reads that add to what it
//! measures, and a number that nobody knows stops them all.
use culprit_model::{MeasuredLoad, error::PressureReading};
use culprit_protocol::recipes::ReadUse;

/// What the server says about one load, and from which value on that is too much.
pub(crate) struct Reading {
    pub load: MeasuredLoad,
    /// The source's own name for it.
    pub metric: &'static str,
    pub value: Option<f64>,
    pub limit: f64,
}

impl Reading {
    fn is_at_its_limit(&self) -> bool {
        self.value.is_none_or(|value| value >= self.limit)
    }

    fn pressure(&self, sample_age_seconds: u32) -> PressureReading {
        PressureReading {
            scope: self.load.scope,
            resource: self.value.map(|_| self.load.resource),
            metric: Some(self.metric.to_owned()),
            value: self.value,
            limit: Some(self.limit),
            sample_age_seconds: Some(sample_age_seconds),
        }
    }
}

/// The loads that have room, if a read that uses this may go on. One that is at its limit isn't among them, also if
/// this read passes it, because the others still wait for it.
pub(crate) fn admit(
    uses: ReadUse,
    readings: &[Reading],
    sample_age_seconds: u32,
) -> Result<Vec<MeasuredLoad>, PressureReading> {
    let is_unknown = |reading: &&Reading| reading.value.is_none();
    let stops = |reading: &&Reading| reading.is_at_its_limit() && uses.adds_to(reading.load.resource);
    if let Some(reading) = readings.iter().find(is_unknown).or_else(|| readings.iter().find(stops)) {
        return Err(reading.pressure(sample_age_seconds));
    }
    let mut room = Vec::new();
    for reading in readings {
        let is_full = readings.iter().any(|other| other.load == reading.load && other.is_at_its_limit());
        if !is_full && !room.contains(&reading.load) {
            room.push(reading.load);
        }
    }
    Ok(room)
}

#[cfg(test)]
mod tests;
