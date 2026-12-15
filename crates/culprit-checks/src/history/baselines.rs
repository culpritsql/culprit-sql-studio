//! Decide how far a counter comparison can reach without crossing a gap in its native proof.

use super::HISTORY_SECONDS;
use culprit_model::period::epoch;

const MIN_WINDOW_COVERAGE: f64 = 0.8;
const MAX_WINDOW_OVERSHOOT: f64 = 1.25;
pub const MAX_COUNTER_READS: usize = 200;

/// Hours a growth baseline must be behind the scan: under that, a size difference is noise turned into a rate.
pub const GROWTH_MIN_HOURS: f64 = culprit_model::workload::PER_DAY_MIN_HOURS;
/// Scans read, newest first, looking for one old enough of the same database.
pub const GROWTH_CANDIDATES: usize = 5;

pub fn predates(before: &str, after: &str) -> bool {
    culprit_model::time::canonical_time(before)
        .ok()
        .zip(culprit_model::time::canonical_time(after).ok())
        .is_some_and(|(before, after)| before < after)
}

pub fn growth_cutoff(taken_at: &str) -> Option<f64> {
    Some(epoch(taken_at)? - GROWTH_MIN_HOURS * 3600.0)
}

pub struct CounterWindow {
    now: f64,
    min_cover: f64,
    max_age: f64,
}

impl CounterWindow {
    pub fn new(taken_at: &str, window_minutes: u32) -> Option<Self> {
        let now = epoch(taken_at)?;
        let seconds = f64::from(window_minutes) * 60.0;
        Some(Self { now, min_cover: seconds * MIN_WINDOW_COVERAGE, max_age: seconds * MAX_WINDOW_OVERSHOOT })
    }

    pub fn includes_file(&self, at: f64) -> bool {
        (self.now - HISTORY_SECONDS.max(self.max_age)..self.now).contains(&at)
    }

    /// The scan that initiated a comparison can share a timestamp with its immediate predecessor.
    pub fn age(&self, taken_at: &str, immediate: bool) -> Option<f64> {
        let age = self.now - epoch(taken_at)?;
        (age > 0.0 || (immediate && age == 0.0)).then_some(age)
    }

    /// Candidates arrive newest first. Stop at the first missing proof or after testing one older witness.
    pub fn choose<T>(
        &self,
        mut candidates: impl Iterator<Item = (f64, T)>,
        eligible: impl Fn(&T) -> bool,
        zero_cover: impl Fn(&T) -> UnchangedCounters,
    ) -> Option<Baselines<T>> {
        let (mut age, closest) = candidates.next()?;
        let verified = eligible(&closest);
        let mut selected = Baselines { closest, verified, in_window: None, extension: None };
        if !verified {
            return Some(selected);
        }
        for (next_age, candidate) in candidates {
            if !eligible(&candidate) {
                break;
            }
            if next_age <= self.max_age {
                selected.in_window = Some(candidate);
                age = next_age;
                continue;
            }
            if age < self.min_cover {
                let proof = zero_cover(&candidate);
                selected.extension = Some((candidate, proof));
            }
            break;
        }
        Some(selected)
    }
}

/// Each witness must prove unchanged counters per index, never just equal table totals.
pub struct UnchangedCounters {
    pub escalations: bool,
    pub contention: bool,
}

/// Ordinary operational counters always use the closest matching scan. The two index measures
/// can independently extend their proof to an older compatible scan.
pub struct Baselines<T> {
    pub closest: T,
    verified: bool,
    in_window: Option<T>,
    extension: Option<(T, UnchangedCounters)>,
}

impl<T> Baselines<T> {
    pub fn escalations(&self) -> Option<&T> {
        self.selected(|proof| proof.escalations)
    }

    pub fn contention(&self) -> Option<&T> {
        self.selected(|proof| proof.contention)
    }

    fn selected(&self, covered: impl FnOnce(&UnchangedCounters) -> bool) -> Option<&T> {
        if !self.verified {
            return None;
        }
        if let Some((older, proof)) = &self.extension
            && covered(proof)
        {
            return Some(older);
        }
        Some(self.in_window.as_ref().unwrap_or(&self.closest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hour() -> CounterWindow {
        CounterWindow::new("2026-03-21T04:05:06Z", 60).unwrap()
    }

    #[test]
    fn a_missing_native_proof_does_not_replace_the_operational_comparison_or_read_older_scans() {
        let candidates = std::iter::once((20.0, 1)).chain(std::iter::from_fn(|| panic!("read past a gap")));
        let chosen = hour().choose(candidates, |_| false, |_| unreachable!()).unwrap();
        assert_eq!(chosen.closest, 1);
        assert!(chosen.escalations().is_none() && chosen.contention().is_none());
    }

    #[test]
    fn a_compatible_older_scan_extends_only_the_proof_it_carries() {
        let candidates = [(20.0, 1), (600.0, 2), (5000.0, 3)]
            .into_iter()
            .chain(std::iter::from_fn(|| panic!("read past the extension")));
        let chosen = hour()
            .choose(candidates, |_| true, |_| UnchangedCounters { escalations: false, contention: true })
            .unwrap();
        assert_eq!(chosen.closest, 1);
        assert_eq!(chosen.escalations(), Some(&2));
        assert_eq!(chosen.contention(), Some(&3));
    }

    #[test]
    fn a_covering_scan_does_not_borrow_an_older_proof() {
        let candidates = [(60.0, 1), (3600.0, 2), (5000.0, 3)].into_iter();
        let chosen = hour().choose(candidates, |_| true, |_| unreachable!()).unwrap();
        assert_eq!(chosen.escalations(), Some(&2));
        assert_eq!(chosen.contention(), Some(&2));
    }
}
