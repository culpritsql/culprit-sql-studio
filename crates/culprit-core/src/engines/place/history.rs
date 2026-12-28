//! What each engine compares of two scans, behind the types of its own facts.
use super::Place;
use crate::{FindingFacts, ObservationBody, SnapshotDraft, facts::EngineFact};
use culprit_check_kit::{
    own_checks::OwnIndexAdvice,
    own_history::{ComparedScan, CountedFinding, CountedSince, CounterStart, OwnHistory, PlanRecovery},
};
use culprit_model::{BaselineReference, ScanReference, finding::Finding, reports::digest::PlanBaseline};
use std::borrow::Cow;

type Recorded = Finding<FindingFacts>;

/// How many events came to the first finding after the scan that made the second one.
pub(crate) type EventsSince<'s> = Box<dyn Fn(&Recorded, &Recorded, &ScanReference) -> Option<f64> + 's>;

/// How far an earlier scan goes for each group of an engine's counters.
pub(crate) type CountsOf<'s> = Box<dyn Fn(&SnapshotDraft) -> Vec<CountedSince> + 's>;

pub(crate) trait EngineHistory {
    /// Whether an earlier scan can give anything of the engine's own its start.
    fn compares(&self, later: &SnapshotDraft) -> bool;
    /// Gives the facts of the engine that each hold their own start what the earlier scan `reference` counted.
    fn compare(&self, earlier: &SnapshotDraft, later: &mut SnapshotDraft, reference: &ScanReference);
    /// The earlier scans that the engine's own facts were compared with.
    fn baselines(&self, snapshot: &SnapshotDraft) -> Vec<BaselineReference>;
    /// How far an earlier scan goes for each group of the engine's counters.
    fn counted_since<'s>(&'s self, later: &'s SnapshotDraft) -> CountsOf<'s>;
    /// Writes down where each group of counters starts. A group without an earlier scan has no start.
    fn start_counters<'e>(&self, later: &mut SnapshotDraft, starts: &dyn Fn(usize) -> Option<&'e SnapshotDraft>);
    /// Reads the earlier scans, newest first, until every fact that starts at one of them has its start.
    fn start_at_newest(&self, later: &mut SnapshotDraft, earlier: &mut dyn Iterator<Item = Cow<'_, SnapshotDraft>>);
    /// Whether the counters that a digest tells about already have a start.
    fn has_digest_start(&self, later: &SnapshotDraft) -> bool;
    /// Lets the counters that a digest tells about start at its previous report.
    fn start_digest(&self, later: &mut SnapshotDraft, previous: Option<&SnapshotDraft>);
    fn event_count(&self, finding: &Recorded) -> Option<f64>;
    fn events_since<'s>(&'s self, later: &'s SnapshotDraft) -> EventsSince<'s>;
    fn plan_recovery(&self, baseline: &PlanBaseline, snapshot: &SnapshotDraft) -> PlanRecovery;
}

fn counted(finding: &Recorded) -> CountedFinding<'_> {
    CountedFinding { facts: &finding.facts.base, metrics: &finding.metrics }
}

impl<Own: OwnIndexAdvice + OwnHistory> Place<Own> {
    fn compared<'s>(&self, snapshot: &'s SnapshotDraft) -> ComparedScan<'s, Own> {
        let on_index = |index: &'s crate::IndexStat| index.native.as_ref().and_then(self.on_index);
        ComparedScan {
            reference: snapshot.into(),
            names_its_database: snapshot.identity_names_this_database(),
            observed: self.facts(snapshot).observed,
            indexes: snapshot.indexes.iter().map(|index| (&index.base, on_index(index))).collect(),
            sources: &snapshot.sources,
            prepared: Own::Compared::default(),
        }
    }

    /// Lends the facts that a scan holds once, to write in them, beside the rest of the same scan.
    fn record(&self, later: &mut SnapshotDraft, write: impl FnOnce(&mut Own::Recorded, &ComparedScan<'_, Own>)) {
        let mut native = later.native.take();
        if let Some(facts) = native.as_mut().and_then(self.recorded_mut) {
            write(facts, &self.compared(later));
        }
        later.native = native;
    }
}

impl<Own: OwnIndexAdvice + OwnHistory> EngineHistory for Place<Own>
where
    EngineFact: From<Own>,
{
    fn compares(&self, later: &SnapshotDraft) -> bool {
        let later = self.compared(later);
        later.observed.iter().any(|fact| fact.comparison().is_some())
            || Own::COUNTERS.iter().any(|group| (group.counts)(&later))
    }

    #[cfg_attr(
        not(engine_answers = "every"),
        expect(unreachable_code, reason = "EngineFact is uninhabited in a host without native engines.")
    )]
    fn compare(&self, earlier: &SnapshotDraft, later: &mut SnapshotDraft, reference: &ScanReference) {
        let earlier = self.facts(earlier);
        for row in &mut later.observations {
            let Some(own) = row.body.engine_fact().and_then(self.fact) else { continue };
            let Some(comparison) = own.comparison() else { continue };
            row.body = ObservationBody::Engine(comparison(own, &earlier, reference).into());
        }
    }

    fn baselines(&self, snapshot: &SnapshotDraft) -> Vec<BaselineReference> {
        Own::baselines(&self.facts(snapshot))
    }

    fn counted_since<'s>(&'s self, later: &'s SnapshotDraft) -> CountsOf<'s> {
        let later = self.compared(later);
        Box::new(move |earlier| {
            let earlier = self.compared(earlier);
            Own::COUNTERS.iter().map(|group| (group.since)(&later, &earlier)).collect()
        })
    }

    fn start_counters<'e>(&self, later: &mut SnapshotDraft, starts: &dyn Fn(usize) -> Option<&'e SnapshotDraft>) {
        self.record(later, |facts, later| {
            for (group, counters) in Own::COUNTERS.iter().enumerate() {
                let earlier = starts(group).map(|earlier| self.compared(earlier));
                (counters.keep)(facts, later, earlier.as_ref());
            }
        });
    }

    fn start_at_newest(&self, later: &mut SnapshotDraft, earlier: &mut dyn Iterator<Item = Cow<'_, SnapshotDraft>>) {
        self.record(later, |facts, later| {
            let mut open: Vec<_> = Own::NEWEST.iter().filter(|start| (start.wanted)(later)).collect();
            while !open.is_empty()
                && let Some(earlier) = earlier.next()
            {
                let earlier = self.compared(&earlier);
                open.retain(|start| !(start.take)(facts, &earlier));
            }
        });
    }

    fn has_digest_start(&self, later: &SnapshotDraft) -> bool {
        let known = self.baselines(later);
        told_by_digest::<Own>().any(|counters| known.iter().any(|baseline| baseline.purpose == counters.purpose))
    }

    fn start_digest(&self, later: &mut SnapshotDraft, previous: Option<&SnapshotDraft>) {
        self.record(later, |facts, later| {
            let previous = previous.map(|previous| self.compared(previous));
            for counters in told_by_digest::<Own>() {
                (counters.keep)(facts, later, previous.as_ref());
            }
        });
    }

    fn event_count(&self, finding: &Recorded) -> Option<f64> {
        Own::event_count(counted(finding))
    }

    fn events_since<'s>(&'s self, later: &'s SnapshotDraft) -> EventsSince<'s> {
        let scan = self.compared(later);
        Box::new(move |finding, prior, previous| {
            let facts = later.native.as_ref().and_then(self.recorded)?;
            Own::events_since(facts, &scan, counted(finding), counted(prior), previous)
        })
    }

    fn plan_recovery(&self, baseline: &PlanBaseline, snapshot: &SnapshotDraft) -> PlanRecovery {
        Own::plan_recovery(baseline, snapshot.workload.as_ref(), &snapshot.sources)
    }
}

fn told_by_digest<Own: OwnHistory>() -> impl Iterator<Item = &'static CounterStart<Own>> {
    Own::COUNTERS.iter().filter(|counters| counters.told_by_digest)
}
