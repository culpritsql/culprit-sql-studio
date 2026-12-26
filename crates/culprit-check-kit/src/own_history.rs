//! What an engine compares of two scans. Core finds the earlier scan and says which one it was.

use crate::own_checks::{OwnChecks, OwnFacts, only_one};
use culprit_model::{
    BaselinePurpose, BaselineReference, Metric, ScanReference, SourceOutcome,
    catalog::IndexStat,
    finding::FindingFacts,
    reports::digest::PlanBaseline,
    workload::{PlanVariant, Workload},
};

/// The same fact, with what the earlier scan counted. It keeps no start that this earlier scan doesn't confirm.
pub type Comparison<Own> = fn(&Own, &OwnFacts<'_, Own>, &ScanReference) -> Own;

/// One of the two scans of a comparison. The facts that a scan holds once aren't among it, because a start is written
/// into them.
pub struct ComparedScan<'s, Own: OwnHistory> {
    pub reference: ScanReference,
    /// Whether the scan is sure which database it read.
    pub names_its_database: bool,
    pub observed: Vec<&'s Own>,
    /// Every index, with what the engine itself keeps on it.
    pub indexes: Vec<(&'s IndexStat, Option<&'s Own::OnIndex>)>,
    pub sources: &'s [SourceOutcome],
    pub prepared: Own::Compared<'s>,
}

impl<'s, Own: OwnHistory> ComparedScan<'s, Own> {
    /// The one fact of its kind. Two of them contradict each other, so neither counts.
    pub fn only<T>(&self, read: impl Fn(&'s Own) -> Option<&'s T>) -> Option<&'s T> {
        only_one(&self.observed, read)
    }
}

/// How far an earlier scan goes for one group of counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CountedSince {
    /// At least one counter is in both scans, and nobody reset it in between.
    pub comparable: bool,
    /// All counters of the later scan are, and none of them counted anything since. Such a scan also speaks for the time
    /// between it and the scans after it.
    pub unchanged: bool,
}

impl CountedSince {
    /// `grew` has one entry for each of the `measured` things whose counters both scans can compare.
    pub fn of(grew: impl IntoIterator<Item = bool>, measured: usize) -> Self {
        let (mut compared, mut quiet) = (0, true);
        for grew in grew {
            compared += 1;
            quiet &= !grew;
        }
        Self { comparable: compared > 0, unchanged: quiet && measured > 0 && compared == measured }
    }
}

/// A group of counters that starts at the earlier scan which covers the window best for this group alone.
pub struct CounterStart<Own: OwnHistory> {
    pub purpose: BaselinePurpose,
    /// Whether a digest tells how many events came to these counters. Then they start at its previous report.
    pub told_by_digest: bool,
    pub counts: fn(&ComparedScan<'_, Own>) -> bool,
    pub since: fn(later: &ComparedScan<'_, Own>, earlier: &ComparedScan<'_, Own>) -> CountedSince,
    /// Writes down what the earlier scan counted. Without an earlier scan, an older start goes too.
    pub keep: fn(&mut Own::Recorded, later: &ComparedScan<'_, Own>, earlier: Option<&ComparedScan<'_, Own>>),
}

/// A fact that starts at the newest earlier scan which has it. An older start stays if no scan has one.
pub struct NewestStart<Own: OwnHistory> {
    pub wanted: fn(later: &ComparedScan<'_, Own>) -> bool,
    /// Whether this earlier scan has it. Then it's written down.
    pub take: fn(&mut Own::Recorded, earlier: &ComparedScan<'_, Own>) -> bool,
}

/// A finding, as far as it says how many events it counted.
#[derive(Clone, Copy)]
pub struct CountedFinding<'a> {
    pub facts: &'a FindingFacts,
    pub metrics: &'a [Metric],
}

/// Whether a query is as fast again as it was before its plan changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanRecovery {
    /// The engine doesn't compare plans that it keeps.
    Unsupported,
    Unproven(String),
    Confirmed,
}

pub trait OwnHistory: OwnChecks {
    /// What the comparisons of one scan share.
    type Compared<'s>: Default;
    const COUNTERS: &'static [CounterStart<Self>];
    const NEWEST: &'static [NewestStart<Self>];
    /// How this fact takes its start from an earlier scan. `None` is a fact that counts nothing.
    fn comparison(&self) -> Option<Comparison<Self>>;
    /// The earlier scans that the engine's own facts were compared with.
    fn baselines(facts: &OwnFacts<'_, Self>) -> Vec<BaselineReference>;
    /// How many events this finding counted, also none. `None` is a finding that counts no events.
    fn event_count(finding: CountedFinding<'_>) -> Option<f64>;
    /// How many events came after the scan `previous`, which made the finding `prior`. `None` if the facts of the later scan
    /// don't start there, or if both findings aren't about the same counters.
    fn events_since(
        recorded: &Self::Recorded,
        later: &ComparedScan<'_, Self>,
        finding: CountedFinding<'_>,
        prior: CountedFinding<'_>,
        previous: &ScanReference,
    ) -> Option<f64>;
    fn plan_recovery<P, C, R, W>(
        baseline: &PlanBaseline,
        workload: Option<&Workload<P, C, PlanVariant<R>, W>>,
        sources: &[SourceOutcome],
    ) -> PlanRecovery;
}

#[cfg(test)]
mod tests {
    use super::CountedSince;

    #[test]
    fn only_quiet_counters_of_everything_that_was_measured_speak_for_a_longer_time() {
        let since = |grew: &[bool], measured| {
            let CountedSince { comparable, unchanged } = CountedSince::of(grew.iter().copied(), measured);
            (comparable, unchanged)
        };
        assert_eq!(since(&[false, false], 2), (true, true));
        assert_eq!(since(&[false, true], 2), (true, false), "one counted something");
        assert_eq!(since(&[false, false], 3), (true, false), "nobody knows about the third");
        assert_eq!(since(&[], 2), (false, false));
        assert_eq!(since(&[], 0), (false, false), "nothing was measured, so nothing is known to be quiet");
    }
}
