//! Choose a unique definition read or a preceding, disjoint counter roster.
//! Ties stay ambiguous regardless of the order in which the originals arrived.
mod roster;
pub use roster::{CounterRoster, SelectedDefinitions, SelectedPlans, StatementRecord};

use super::{
    OriginalProjection,
    catalog::{CatalogSource, ReadOwner},
    state::SnapshotEnvelope,
};
use chrono::{DateTime, Utc};
use culprit_model::{Result, SourceState, StateSourceCoverage, parse_utc_instant};
use culprit_protocol::{DatasetFields, NativeReadContext, RetainedRecord};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Companion {
    Definitions,
    KeptPlans,
    PrecedingCounters,
}

type Original<'a, Row> = &'a OriginalProjection<'a, Row>;

impl Companion {
    /// A list of texts or plans may lack some of them, because each statement shows whether it has one. Nobody can see
    /// from the counters which ones are missing.
    fn accepts(self, read: &StateSourceCoverage) -> bool {
        let ended_well = read.state == SourceState::Partial && read.stopped.is_none() && read.error_code.is_none();
        read.complete_scope || self != Self::PrecedingCounters && ended_well
    }

    /// The caller orders originals with the primary capture first. A second interval can
    /// start at a previous capture, but the original primary can never serve as its own input.
    fn select<'a, Row: RetainedRecord>(
        self,
        primary: Original<'_, Row>,
        native_view: &str,
        originals: &[Original<'a, Row>],
    ) -> Result<Option<Original<'a, Row>>>
    where
        Row::Source: CatalogSource,
    {
        let Some(series) = primary.source().catalog_scope() else { return Ok(None) };
        let Some(ReadOwner::CatalogAcquisition(context)) = series.owner else { return Ok(None) };
        let dataset = match self {
            Self::Definitions => DatasetFields::StatementDefinitions,
            Self::KeptPlans => DatasetFields::RetainedPlans,
            Self::PrecedingCounters => DatasetFields::StatementCounters,
        };
        let mut candidates = CompanionSelection::new(context, self)?;
        for (position, &candidate) in originals.iter().enumerate() {
            let source = candidate.source();
            if candidate.capture() == primary.capture()
                || source.target() != primary.source().target()
                || !candidate.is_read_complete()
            {
                continue;
            }
            let Some(header) = source.snapshot() else { continue };
            // The outer capture name differs between counters and SQL definitions.
            // Compare the covered native view before choosing the closest observation.
            let [coverage] = header.sources.as_slice() else { continue };
            if header.dataset != dataset || coverage.source != native_view || !self.accepts(coverage) {
                continue;
            }
            let Some(scope) = source.catalog_scope() else { continue };
            if scope.partition != series.partition || self == Self::PrecedingCounters && scope.name != series.name {
                continue;
            }
            let Some(ReadOwner::CatalogAcquisition(acquisition)) = scope.owner else { continue };
            candidates.offer(position, acquisition)?;
        }
        Ok(candidates.selected().map(|position| originals[position]))
    }
}

struct Candidate {
    clock: DateTime<Utc>,
    position: Option<usize>,
}

impl Candidate {
    fn offer(slot: &mut Option<Self>, clock: DateTime<Utc>, position: usize, better: impl Fn(DateTime<Utc>) -> bool) {
        match slot {
            Some(best) if clock == best.clock => best.position = None,
            Some(best) if !better(best.clock) => {}
            _ => *slot = Some(Self { clock, position: Some(position) }),
        }
    }
}

/// Chooses an input position by native read clocks, independent of delivery or iteration order.
/// The caller checks the candidate's dataset and custody before offering it.
pub struct CompanionSelection<'a> {
    primary: &'a NativeReadContext,
    kind: Companion,
    cutoff: DateTime<Utc>,
    earlier: Option<Candidate>,
    later: Option<Candidate>,
}

impl<'a> CompanionSelection<'a> {
    /// Prefer the last definition read ending by the primary's close, then the earliest later one.
    pub fn definitions(primary: &'a NativeReadContext) -> Result<Self> {
        Self::new(primary, Companion::Definitions)
    }

    fn new(primary: &'a NativeReadContext, kind: Companion) -> Result<Self> {
        let cutoff = match kind {
            Companion::Definitions | Companion::KeptPlans => parse_utc_instant(&primary.observed_until)?,
            Companion::PrecedingCounters => parse_utc_instant(&primary.observed_from)?,
        };
        Ok(Self { primary, kind, cutoff, earlier: None, later: None })
    }

    pub fn offer(&mut self, position: usize, candidate: &NativeReadContext) -> Result<()> {
        // Whether the role has to be known is up to the engine. Some servers have none.
        if !self.primary.has_qualified_local_owner()
            || !candidate.has_qualified_local_owner()
            || self.primary.target.database().is_none()
            || !self.primary.target.same_resource(&candidate.target)
            || self.primary.partition != candidate.partition
            || self.primary.database_writable != candidate.database_writable
        {
            return Ok(());
        }
        let until = parse_utc_instant(&candidate.observed_until)?;
        if until <= self.cutoff {
            Candidate::offer(&mut self.earlier, until, position, |best| until > best);
        } else if self.kind != Companion::PrecedingCounters {
            let from = parse_utc_instant(&candidate.observed_from)?;
            Candidate::offer(&mut self.later, from, position, |best| from < best);
        }
        Ok(())
    }

    /// A tie at the winning clock is ambiguous, even if a more distant read exists.
    pub fn selected(self) -> Option<usize> {
        self.earlier.or(self.later).and_then(|best| best.position)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::context;
    use super::*;
    use culprit_protocol::SourcePartition;

    #[test]
    fn definition_selection_requires_a_proven_same_resource_and_preserves_a_native_alias() {
        use culprit_model::DatabaseLocation;
        use culprit_protocol::CollectionTarget;

        let mut primary = context(10, 11);
        let mut other = context(10, 11);
        let select = |first: &NativeReadContext, next: &NativeReadContext| {
            let mut candidates = CompanionSelection::definitions(first).unwrap();
            candidates.offer(4, next).unwrap();
            candidates.selected()
        };
        let CollectionTarget::Database(database) = &mut other.target else { unreachable!() };
        database.location = DatabaseLocation::Server { host: "other.example".into(), port: 5432, instance: None };
        assert_eq!(select(&primary, &other), None);
        for read in [&mut primary, &mut other] {
            let CollectionTarget::Database(database) = &mut read.target else { unreachable!() };
            database.incarnation = Some("native-database".into());
        }
        assert_eq!(select(&primary, &other), Some(4));
        primary.partition = SourcePartition::Target;
        other.partition = SourcePartition::Target;
        assert_eq!(select(&primary, &other), None);
    }

    #[test]
    fn both_local_clocks_must_be_valid_and_even_a_named_shared_resource_is_not_a_database() {
        let local = context(10, 11);
        let reversed = context(11, 10);
        let mut shared = local.clone();
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &local.partition else { unreachable!() };
        shared.target = culprit_protocol::CollectionTarget::Shared(member.clone());
        assert!(shared.has_qualified_local_owner());
        for (primary, candidate) in [(&reversed, &local), (&local, &reversed), (&shared, &shared)] {
            let mut candidates = CompanionSelection::definitions(primary).unwrap();
            candidates.offer(0, candidate).unwrap();
            assert_eq!(candidates.selected(), None);
        }
    }

    #[test]
    fn ties_in_the_best_definition_window_never_fall_back_to_an_older_or_later_read() {
        let primary = context(10, 11);
        let reads = [context(6, 8), context(8, 9), context(7, 9), context(11, 12)];
        for order in [[0, 1, 2, 3], [3, 2, 1, 0]] {
            let mut candidates = CompanionSelection::definitions(&primary).unwrap();
            for position in order {
                candidates.offer(position, &reads[position]).unwrap();
            }
            assert_eq!(candidates.selected(), None);
        }
    }

    #[test]
    fn companions_use_the_nearest_unambiguous_clock_and_the_same_read_owner() {
        let primary = context(10, 11);
        let mut definitions = CompanionSelection::new(&primary, Companion::Definitions).unwrap();
        let mut counters = CompanionSelection::new(&primary, Companion::PrecedingCounters).unwrap();
        let mut role = context(9, 10);
        role.database_writable = Some(false);
        let mut other = context(9, 10);
        let SourcePartition::InstanceLocal { epoch, .. } = &mut other.partition else { unreachable!() };
        *epoch = Some("later-generation".into());
        for (position, read) in
            [context(11, 12), context(7, 8), context(8, 9), context(8, 9), role, other, context(10, 11)]
                .iter()
                .enumerate()
        {
            definitions.offer(position, read).unwrap();
            counters.offer(position, read).unwrap();
        }
        assert_eq!(definitions.selected(), Some(6));
        assert_eq!(counters.selected(), None);
        let mut fallback = CompanionSelection::new(&primary, Companion::Definitions).unwrap();
        fallback.offer(8, &context(12, 13)).unwrap();
        fallback.offer(9, &context(11, 12)).unwrap();
        assert_eq!(fallback.selected(), Some(9));
    }

    #[test]
    fn a_list_of_texts_may_lack_some_but_the_counters_may_not() {
        use culprit_model::{
            coverage::{CostliestPart, SourcePart},
            error_detail::CollectionStop,
        };
        let read = |complete| StateSourceCoverage::observed("test_statements".into(), 5, complete);
        let costliest = read(true).with_part(Some(SourcePart::Costliest(CostliestPart { read: 5, of: 9 })));
        let stopped = StateSourceCoverage { stopped: Some(CollectionStop::RowLimit), ..read(false) };
        for (coverage, texts, counters) in [(read(true), true, true), (costliest, true, false), (stopped, false, false)]
        {
            assert_eq!(Companion::Definitions.accepts(&coverage), texts, "{coverage:?}");
            assert_eq!(Companion::KeptPlans.accepts(&coverage), texts, "{coverage:?}");
            assert_eq!(Companion::PrecedingCounters.accepts(&coverage), counters, "{coverage:?}");
        }
    }

    #[test]
    fn a_read_that_does_not_know_its_role_only_goes_with_one_that_does_not_either() {
        let without_role = |from, until| NativeReadContext { database_writable: None, ..context(from, until) };
        for kind in [Companion::Definitions, Companion::PrecedingCounters] {
            let goes_with = |primary: &NativeReadContext, other: &NativeReadContext| {
                let mut selection = CompanionSelection::new(primary, kind).unwrap();
                selection.offer(1, other).unwrap();
                selection.selected().is_some()
            };
            assert!(goes_with(&without_role(10, 11), &without_role(8, 9)));
            assert!(!goes_with(&without_role(10, 11), &context(8, 9)));
            assert!(!goes_with(&context(10, 11), &without_role(8, 9)));
        }
    }
}
