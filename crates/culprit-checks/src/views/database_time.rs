//! Database time and the duration for which the source actually measured it.
use culprit_model::{
    UtcInstant, format,
    workload::{Timeline, Workload},
};

pub(super) struct DatabaseTime<'a> {
    timeline: &'a Timeline,
    boundaries: Vec<f64>,
}

#[derive(Default)]
pub(super) struct Observation {
    pub milliseconds: f64,
    pub seconds: f64,
    pub missing: bool,
}

impl Observation {
    pub fn complete_total(self) -> Option<f64> {
        (!self.missing && self.seconds > 0.0).then_some(self.milliseconds)
    }
}

impl<'a> DatabaseTime<'a> {
    pub fn from_workload<P, C, V, W>(workload: &'a Workload<P, C, V, W>) -> Option<Self> {
        let timeline = workload.timeline.as_ref().filter(|t| !t.is_empty())?;
        let mut boundaries: Vec<_> = timeline.starts.iter().map(|s| format::epoch_seconds(s)).collect::<Option<_>>()?;
        boundaries.push(format::epoch_seconds(UtcInstant::parse(&timeline.end).ok()?.as_str())?);
        if boundaries.windows(2).any(|span| span[0] >= span[1]) {
            return None;
        }
        // A window can start inside the first bucket. The source excluded the preceding time.
        if let Some(from) = workload.window_start.as_deref().and_then(format::epoch_seconds)
            && from > boundaries[0]
            && from < boundaries[1]
        {
            boundaries[0] = from;
        }
        Some(Self { timeline, boundaries })
    }

    pub fn start(&self) -> f64 {
        self.boundaries[0]
    }

    pub fn end(&self) -> f64 {
        self.boundaries[self.timeline.len()]
    }

    pub fn bucket_count(&self) -> usize {
        self.timeline.len()
    }

    pub fn within(&self, from: f64, to: f64) -> Option<Observation> {
        if from >= to || !from.is_finite() || !to.is_finite() {
            return None;
        }
        let mut observed = Observation { missing: from < self.start() || to > self.end(), ..Observation::default() };
        for (i, span) in self.boundaries.windows(2).enumerate() {
            let overlap = span[1].min(to) - span[0].max(from);
            if overlap <= 0.0 {
                continue;
            }
            let Some((time, _)) = self.timeline.complete_totals(i) else {
                observed.missing = true;
                continue;
            };
            observed.seconds += overlap;
            observed.milliseconds += time * (overlap / (span[1] - span[0]));
        }
        observed.milliseconds.is_finite().then_some(observed)
    }
}

#[cfg(test)]
pub(super) mod tests;
