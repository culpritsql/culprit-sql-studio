//! The counters of a pool's waits need the proof of the pool, also in a capture without any rows.
use super::{MssqlPoolCurrentAuthority, is_mssql_pool_shared_target};
use crate::{dataset::MssqlDataset, facts::MssqlFact};
use culprit_model::{MeasurementScope, i18n::Message};
use culprit_protocol::{
    CollectionTarget, ObservationReadContext,
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead, snapshot::OwnWaitCounters},
};

impl<Request, Source, Row> OwnWaitCounters for MssqlFact<Request, Source, Row> {
    const DATASET: MssqlDataset = MssqlDataset::WaitCounters;

    fn proves(scope: Option<&Self>, read: &WaitCounterRead<'_>) -> bool {
        let native = read.context().and_then(ObservationReadContext::native);
        let rows = read.observations();
        match scope {
            None => {
                !native.is_some_and(|context| is_mssql_pool_shared_target(&context.target))
                    && rows.iter().all(needs_no_pool)
            }
            Some(Self::MssqlPoolCurrentScope { authority }) => {
                native.is_some_and(|context| authority.matches_context(context))
                    && authority.accepts_sources(read.sources())
                    && rows.iter().all(|row| of_pool(authority, row))
            }
            Some(_) => false,
        }
    }

    fn holds(scope: Option<&Self>, target: &CollectionTarget, wait: &WaitCounterObservation) -> bool {
        match scope {
            None => !is_mssql_pool_shared_target(target) && needs_no_pool(wait),
            Some(Self::MssqlPoolCurrentScope { authority }) => of_pool(authority, wait),
            Some(_) => false,
        }
    }

    fn limitations(&self) -> Vec<Message> {
        match self {
            Self::MssqlPoolCurrentScope { authority } => authority.wait_limitations().into(),
            _ => Vec::new(),
        }
    }
}

fn needs_no_pool(wait: &WaitCounterObservation) -> bool {
    wait.scope != MeasurementScope::Pool
}

fn of_pool(pool: &MssqlPoolCurrentAuthority, wait: &WaitCounterObservation) -> bool {
    pool.accepts_wait_counter(&wait.source, wait.scope, &wait.reset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::pool::{MSSQL_POOL_CURRENT_SOURCE, fixture::authority};
    use culprit_model::{Counter, DatabaseIdentity, ResetMarker, StateSourceCoverage};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    type Fact = MssqlFact<(), (), ()>;

    const FROM: &str = "2026-01-01T00:00:00Z";
    const UNTIL: &str = "2026-01-01T00:00:01Z";

    fn wait(scope: MeasurementScope) -> WaitCounterObservation {
        WaitCounterObservation {
            mechanism: None,
            source: crate::read_sources::activity::WAITS.id.into(),
            wait_type: "WRITELOG".into(),
            scope,
            reset: ResetMarker::Unknown,
            waiting_tasks_count: Counter::new(1),
            wait_time_ms: Counter::new(5),
            signal_wait_time_ms: Counter::new(1),
            max_wait_time_ms: Counter::new(5),
        }
    }

    fn proves(scope: Option<&Fact>, target: &CollectionTarget, waits: &[WaitCounterObservation]) -> bool {
        let context = ObservationReadContext::Native {
            context: Box::new(NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::Target,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                database_writable: Some(true),
            }),
        };
        let source = crate::read_sources::activity::WAITS.id;
        let sources = [StateSourceCoverage::collected(source.into(), waits.len() as u32)];
        Fact::proves(scope, &WaitCounterRead::checked(Some(&context), &sources, waits, true).unwrap())
    }

    fn shop() -> CollectionTarget {
        DatabaseIdentity::server(crate::ID, "shop", "server.example", 1433, None).into()
    }

    fn pool() -> (Fact, CollectionTarget) {
        let authority = authority(FROM, UNTIL);
        let target = CollectionTarget::Shared(authority.before.pool.clone());
        (MssqlFact::MssqlPoolCurrentScope { authority: Box::new(authority) }, target)
    }

    #[test]
    fn a_pool_needs_its_proof_and_a_database_needs_none() {
        let (scope, pool) = pool();
        let (of_pool, of_database) = ([wait(MeasurementScope::Pool)], [wait(MeasurementScope::Database)]);
        for rows in [&of_pool[..], &[]] {
            assert!(proves(Some(&scope), &pool, rows));
            assert!(!proves(None, &pool, rows), "nobody knows whose counters these are");
            assert!(!proves(Some(&scope), &shop(), rows), "the proof is about a pool");
        }
        assert!(proves(None, &shop(), &of_database));
        assert!(!proves(None, &shop(), &of_pool));
        assert!(!proves(Some(&scope), &pool, &of_database));
        assert!(!proves(Some(&MssqlFact::ReadableSecondaryRecoveryScope), &shop(), &of_database));
    }

    #[test]
    fn a_capture_holds_only_the_rows_that_its_scope_explains() {
        let (scope, pool) = pool();
        let (of_pool, of_database) = (wait(MeasurementScope::Pool), wait(MeasurementScope::Database));
        assert!(Fact::holds(Some(&scope), &pool, &of_pool));
        assert!(!Fact::holds(Some(&scope), &pool, &of_database));
        assert!(!Fact::holds(None, &pool, &of_pool));
        assert!(!Fact::holds(None, &pool, &of_database));
        assert!(Fact::holds(None, &shop(), &of_database));
        assert!(!Fact::holds(None, &shop(), &of_pool));
        assert!(!Fact::holds(Some(&MssqlFact::ReadableSecondaryRecoveryScope), &shop(), &of_database));
        let elsewhere = WaitCounterObservation { source: MSSQL_POOL_CURRENT_SOURCE.into(), ..of_pool.clone() };
        assert!(!Fact::holds(Some(&scope), &pool, &elsewhere));
        let guessed = WaitCounterObservation { reset: ResetMarker::Generation("a start".into()), ..of_pool };
        assert!(!Fact::holds(Some(&scope), &pool, &guessed));
    }

    #[test]
    fn only_the_scope_of_a_pool_has_something_to_say_about_its_counters() {
        assert_eq!(pool().0.limitations().len(), 2);
        assert!(Fact::ReadableSecondaryRecoveryScope.limitations().is_empty());
    }
}
