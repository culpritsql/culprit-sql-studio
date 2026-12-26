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
        for (position, &candidate) in originals.iter().enumerate().skip(1) {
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

struct CompanionSelection<'a> {
    primary: &'a NativeReadContext,
    kind: Companion,
    cutoff: DateTime<Utc>,
    earlier: Option<Candidate>,
    later: Option<Candidate>,
}

impl<'a> CompanionSelection<'a> {
    fn new(primary: &'a NativeReadContext, kind: Companion) -> Result<Self> {
        let cutoff = match kind {
            Companion::Definitions | Companion::KeptPlans => parse_utc_instant(&primary.observed_until)?,
            Companion::PrecedingCounters => parse_utc_instant(&primary.observed_from)?,
        };
        Ok(Self { primary, kind, cutoff, earlier: None, later: None })
    }

    fn offer(&mut self, position: usize, candidate: &NativeReadContext) -> Result<()> {
        // Whether the role has to be known is up to the engine. Some servers have none.
        if !self.primary.same_local_database_owner(candidate)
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

    fn selected(self) -> Option<usize> {
        self.earlier.or(self.later).and_then(|best| best.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::SourcePartition;

    fn context(from: u32, until: u32) -> NativeReadContext {
        NativeReadContext {
            target: DatabaseIdentity::server(
                culprit_model::EngineId::from_static("test-owner"),
                "orders",
                "db.example",
                5432,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_model::EngineId::from_static("test-owner"),
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("instance"),
                    native: NativeIdentity::new("primary"),
                }),
                epoch: Some("first-generation".into()),
            },
            observed_from: format!("2026-10-01T{from:02}:00:00Z"),
            observed_until: format!("2026-10-01T{until:02}:00:00Z"),
            database_writable: Some(true),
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
