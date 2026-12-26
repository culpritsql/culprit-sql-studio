//! What a scan of SQL Server takes from an earlier one: the lock waits and escalations that were counted on its indexes, and
//! the compilations of its queries.

use crate::{
    catalog::{
        index_operations::contention::history::{IndexPopulation, events::EscalationEvent},
        projection::MssqlIndexExt,
    },
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnRow},
    },
    plan_cache::runtime::read::StatementSource,
    plan_replacement::recovery_problem,
    query_store::compilation::{baseline::CompilationBaseline, capture::CompilationSnapshot},
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_check_kit::{
    own_checks::OwnFacts,
    own_history::{ComparedScan, Comparison, CountedFinding, CounterStart, NewestStart, OwnHistory, PlanRecovery},
};
use culprit_model::{
    BaselinePurpose, BaselineReference, ScanReference, SourceOutcome,
    catalog::IndexStat,
    reports::digest::PlanBaseline,
    workload::{PlanVariant, Workload},
};
use std::cell::OnceCell;

impl<Row: OwnRow<Source: StatementSource> + 'static> OwnHistory for FactIn<Row> {
    type Compared<'s> = OnceCell<IndexPopulation<'s>>;
    const COUNTERS: &'static [CounterStart<Self>] = &[
        CounterStart {
            purpose: BaselinePurpose::Escalations,
            told_by_digest: true,
            counts: counts_on_indexes,
            since: |later, earlier| index_counters(later).escalations_since(index_counters(earlier)),
            keep: |facts, later, earlier| {
                facts.escalations_before =
                    earlier.and_then(|earlier| index_counters(later).escalations_from(index_counters(earlier)));
            },
        },
        CounterStart {
            purpose: BaselinePurpose::Contention,
            told_by_digest: false,
            counts: counts_on_indexes,
            since: |later, earlier| index_counters(later).locks_since(index_counters(earlier)),
            keep: |facts, later, earlier| {
                facts.contention_before =
                    earlier.and_then(|earlier| index_counters(later).locks_from(index_counters(earlier)));
            },
        },
    ];
    const NEWEST: &'static [NewestStart<Self>] = &[NewestStart {
        wanted: |later| compilations(later).is_some(),
        take: |facts, earlier| {
            let found = compilations_from(earlier);
            let is_found = found.is_some();
            if is_found {
                facts.compilations_before = found;
            }
            is_found
        },
    }];

    /// What SQL Server compares with an earlier scan is in the facts that a scan holds once.
    fn comparison(&self) -> Option<Comparison<Self>> {
        None
    }

    fn baselines(facts: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        facts.recorded.map(MssqlSnapshotFacts::baseline_references).unwrap_or_default()
    }

    fn event_count(finding: CountedFinding<'_>) -> Option<f64> {
        escalations(finding).map(|event| event.count())
    }

    fn events_since(
        recorded: &MssqlSnapshotFacts,
        later: &ComparedScan<'_, Self>,
        finding: CountedFinding<'_>,
        prior: CountedFinding<'_>,
        previous: &ScanReference,
    ) -> Option<f64> {
        let (now, then) = (escalations(finding)?, escalations(prior)?);
        now.increase_since(&then, previous, recorded.escalations_before.as_ref()?, index_counters(later))
    }

    fn plan_recovery<P, C, R, W>(
        baseline: &PlanBaseline,
        workload: Option<&Workload<P, C, PlanVariant<R>, W>>,
        sources: &[SourceOutcome],
    ) -> PlanRecovery {
        recovery_problem(baseline, workload, sources).map_or(PlanRecovery::Confirmed, PlanRecovery::Unproven)
    }
}

fn escalations(finding: CountedFinding<'_>) -> Option<EscalationEvent<'_>> {
    EscalationEvent::recorded(finding.facts, finding.metrics)
}

fn counts_on_indexes<Row: OwnRow<Source: StatementSource> + 'static>(scan: &ComparedScan<'_, FactIn<Row>>) -> bool {
    scan.indexes.iter().any(|(_, own)| own.is_some_and(|own| own.contention.is_some()))
}

/// A scan that isn't sure which database it read has counters, but no other scan can be compared with them.
fn index_counters<'c, 's, Row: OwnRow<Source: StatementSource> + 'static>(
    scan: &'c ComparedScan<'s, FactIn<Row>>,
) -> &'c IndexPopulation<'s> {
    let counted = |&(index, own): &(&'s IndexStat, Option<&'s MssqlIndexExt>)| {
        (index, own.and_then(|own| own.contention.as_ref()))
    };
    scan.prepared.get_or_init(|| {
        let reference = if scan.names_its_database {
            scan.reference.clone()
        } else {
            ScanReference::dated(&scan.reference.taken_at)
        };
        IndexPopulation::from_scan(reference, scan.indexes.iter().map(counted))
    })
}

fn compilations<'s, Row: OwnRow<Source: StatementSource> + 'static>(
    scan: &ComparedScan<'s, FactIn<Row>>,
) -> Option<&'s CompilationSnapshot<Row>> {
    scan.only(|fact| if let MssqlFact::QueryCompilation(read) = fact { Some(&**read) } else { None })
}

/// They cover each query as a whole, so they come from one original read and never from the sum of what several reads
/// selected.
fn compilations_from<Row: OwnRow<Source: StatementSource> + 'static>(
    earlier: &ComparedScan<'_, FactIn<Row>>,
) -> Option<CompilationBaseline> {
    let database = earlier.reference.database.as_ref()?;
    let read = compilations(earlier).filter(|read| read.is_valid_for_database(database))?;
    let state = earlier.sources.iter().find(|source| *source.source == *read.source).map(|source| source.state);
    read.baseline(state, earlier.reference.clone()).ok()
}
