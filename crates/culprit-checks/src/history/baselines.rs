//! Decide how far a counter comparison can reach without crossing a gap in its native proof.

use super::HISTORY_SECONDS;
use culprit_check_kit::own_history::CountedSince;
use culprit_model::period::epoch;

const MIN_WINDOW_COVERAGE: f64 = 0.8;
const MAX_WINDOW_OVERSHOOT: f64 = 1.25;
pub const MAX_COUNTER_READS: usize = 200;

/// Hours a growth baseline must be behind the scan: under that, a size difference is noise turned into a rate.
pub const GROWTH_MIN_HOURS: f64 = culprit_model::workload::PER_DAY_MIN_HOURS;
/// Scans read, newest first, looking for one old enough of the same database.
pub const GROWTH_CANDIDATES: usize = 5;

pub fn predates(before: &str, after: &str) -> bool {
    culprit_model::parse_utc_instant(before)
        .is_ok_and(|before| culprit_model::parse_utc_instant(after).is_ok_and(|after| before < after))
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
    pub fn choose<T>(&self, mut candidates: impl Iterator<Item = EarlierScan<T>>) -> Option<Baselines<T>> {
        let closest = candidates.next()?;
        let mut age = closest.age;
        let mut selected = Baselines { closest, in_window: None, extension: None };
        if !selected.closest.is_comparable() {
            return Some(selected);
        }
        for candidate in candidates {
            if !candidate.is_comparable() {
                break;
            }
            if candidate.age <= self.max_age {
                age = candidate.age;
                selected.in_window = Some(candidate);
                continue;
            }
            if age < self.min_cover {
                selected.extension = Some(candidate);
            }
            break;
        }
        Some(selected)
    }
}

/// An earlier scan, and how far it goes for each group of counters. Every scan has the groups in the same order.
pub struct EarlierScan<T> {
    pub age: f64,
    pub scan: T,
    pub since: Vec<CountedSince>,
}

impl<T> EarlierScan<T> {
    fn is_comparable(&self) -> bool {
        self.since.iter().any(|group| group.comparable)
    }
}

/// Ordinary operational counters always use the closest matching scan. The engine's own groups can each extend their
/// proof to an older compatible scan.
pub struct Baselines<T> {
    closest: EarlierScan<T>,
    in_window: Option<EarlierScan<T>>,
    extension: Option<EarlierScan<T>>,
}

impl<T> Baselines<T> {
    pub fn closest(&self) -> &T {
        &self.closest.scan
    }

    /// Where this group of counters starts.
    pub fn start_of(&self, group: usize) -> Option<&T> {
        if !self.closest.is_comparable() {
            return None;
        }
        let older = self.extension.as_ref().filter(|older| older.since[group].unchanged);
        Some(&older.or(self.in_window.as_ref()).unwrap_or(&self.closest).scan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hour() -> CounterWindow {
        CounterWindow::new("2026-03-21T04:05:06Z", 60).unwrap()
    }

    /// Two groups of counters. Both can be compared, and `quiet` says for which of them nothing was counted since.
    fn earlier<T>(age: f64, scan: T, quiet: [bool; 2]) -> EarlierScan<T> {
        let since = quiet.map(|unchanged| CountedSince { comparable: true, unchanged });
        EarlierScan { age, scan, since: since.to_vec() }
    }

    #[test]
    fn a_missing_native_proof_does_not_replace_the_operational_comparison_or_read_older_scans() {
        for since in [vec![], vec![CountedSince::default(); 2]] {
            let first = EarlierScan { age: 20.0, scan: 1, since };
            let candidates = std::iter::once(first).chain(std::iter::from_fn(|| panic!("read past a gap")));
            let chosen = hour().choose(candidates).unwrap();
            assert_eq!(*chosen.closest(), 1);
            assert!(chosen.start_of(0).is_none() && chosen.start_of(1).is_none());
        }
    }

    #[test]
    fn a_compatible_older_scan_extends_only_the_proof_it_carries() {
        let candidates = [earlier(20.0, 1, [true; 2]), earlier(600.0, 2, [true; 2]), earlier(5000.0, 3, [false, true])]
            .into_iter()
            .chain(std::iter::from_fn(|| panic!("read past the extension")));
        let chosen = hour().choose(candidates).unwrap();
        assert_eq!(*chosen.closest(), 1);
        assert_eq!((chosen.start_of(0), chosen.start_of(1)), (Some(&2), Some(&3)));
    }

    #[test]
    fn a_covering_scan_does_not_borrow_an_older_proof() {
        let candidates = [earlier(60.0, 1, [true; 2]), earlier(3600.0, 2, [true; 2]), earlier(5000.0, 3, [true; 2])];
        let chosen = hour().choose(candidates.into_iter()).unwrap();
        assert_eq!((chosen.start_of(0), chosen.start_of(1)), (Some(&2), Some(&2)));
    }

    #[test]
    fn a_scan_reaches_the_window_from_four_fifths_to_five_quarters_of_it() {
        let reached = |ages: &[f64]| {
            let candidates = ages.iter().map(|&age| earlier(age, age, [true; 2])).collect::<Vec<_>>();
            *hour().choose(candidates.into_iter()).unwrap().start_of(1).unwrap()
        };
        assert_eq!(reached(&[600.0, 4_500.0]), 4_500.0);
        assert_eq!(reached(&[600.0, 2_880.0, 4_501.0]), 2_880.0, "it covers enough of the hour");
        assert_eq!(reached(&[600.0, 2_879.0, 4_501.0]), 4_501.0);
    }

    #[test]
    fn a_scan_counts_only_from_before_this_one() {
        let window = hour();
        assert_eq!(window.age("2026-03-21T04:05:05Z", false), Some(1.0));
        assert_eq!(window.age("2026-03-21T04:05:06Z", false), None);
        assert_eq!(window.age("2026-03-21T04:05:06Z", true), Some(0.0));
        assert_eq!(window.age("2026-03-21T04:05:07Z", true), None);
        let now = epoch("2026-03-21T04:05:06Z").unwrap();
        assert!(window.includes_file(now - HISTORY_SECONDS) && !window.includes_file(now - HISTORY_SECONDS - 1.0));
        assert!(!window.includes_file(now));
        assert!(predates("2026-03-21T04:05:05Z", "2026-03-21T04:05:06Z"));
        assert!(!predates("2026-03-21T04:05:06Z", "2026-03-21T04:05:06Z"));
        assert!(!predates("yesterday", "2026-03-21T04:05:06Z"));
    }
}
