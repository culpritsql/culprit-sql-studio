//! Shared and database counter captures retain their exact membership, native clock and per-source outcome.
use crate::{
    activity::WaitSample, dataset::MssqlDataset, memory_failures::MssqlOutOfMemoryObservation,
    resources::pool::MssqlPoolCurrentAuthority,
};
use culprit_model::StateSourceCoverage;
use culprit_protocol::{CollectionBudget, NativeReadContext};
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CounterRead {
    Waits,
    MemoryFailures,
}
impl CounterRead {
    pub fn dataset(self) -> MssqlDataset {
        match self {
            Self::Waits => MssqlDataset::WaitCounters,
            Self::MemoryFailures => MssqlDataset::MemoryFailures,
        }
    }
}
pub fn wait_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Includes both clocks, original/final authority, source and owned session setup.
    caller.intersection(&CollectionBudget {
        max_queries: 8,
        max_snapshot_rows: 500,
        page_rows: 500,
        page_bytes: 256 * 1024,
        total_bytes: 1024 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 15000,
        ..CollectionBudget::upper_limits()
    })
}
pub enum CounterRows {
    Waits(Vec<WaitSample>),
    MemoryFailures(Vec<MssqlOutOfMemoryObservation>),
}
impl CounterRows {
    pub fn count(&self) -> usize {
        match self {
            Self::Waits(rows) => rows.len(),
            Self::MemoryFailures(rows) => rows.len(),
        }
    }
}
pub const SHARED_WAIT_COUNTERS_CAPTURE_SOURCE: &str = "shared-wait-counter-state";
pub const WAIT_COUNTERS_CAPTURE_SOURCE: &str = "wait-counter-state";
pub const SHARED_MEMORY_FAILURES_CAPTURE_SOURCE: &str = "shared-memory-failure-state";

pub struct CounterFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    pub coverage: StateSourceCoverage,
    pub rows: Option<CounterRows>,
}

impl CounterFrame {
    pub fn capture_source(&self, dataset: MssqlDataset) -> Option<&'static str> {
        use culprit_protocol::CollectionTarget;
        match (dataset, &self.pool, &self.context.target) {
            (MssqlDataset::WaitCounters, Some(_), CollectionTarget::Shared(_)) => {
                Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE)
            }
            (MssqlDataset::WaitCounters, None, CollectionTarget::Shared(_)) => {
                Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE)
            }
            (MssqlDataset::WaitCounters, None, CollectionTarget::Database(_)) => Some(WAIT_COUNTERS_CAPTURE_SOURCE),
            (MssqlDataset::MemoryFailures, None, CollectionTarget::Shared(_)) => {
                Some(SHARED_MEMORY_FAILURES_CAPTURE_SOURCE)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::{CollectionTarget, SourcePartition};

    fn frame(target: CollectionTarget, pool: bool) -> CounterFrame {
        CounterFrame {
            context: NativeReadContext {
                target,
                partition: SourcePartition::Target,
                database_writable: None,
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            pool: pool.then(|| {
                let pool_id = SharedResourceIdentity {
                    engine: crate::ID,
                    kind: SharedResourceKind::Pool,
                    namespace: NativeIdentity::new("server"),
                    native: NativeIdentity::new("pool-a"),
                };
                let point = |at: &str| crate::resources::pool::MssqlPoolCurrentPoint {
                    pool: pool_id.clone(),
                    member: NativeIdentity::new("member-1"),
                    database_id: 5,
                    database_name: "shop".into(),
                    engine_edition: 5,
                    native_tier: Some("GeneralPurpose".into()),
                    server_performance_state: Some(true),
                    database_writable: true,
                    observed_at: at.into(),
                };
                MssqlPoolCurrentAuthority {
                    before: point("2026-01-01T00:00:00Z"),
                    after: point("2026-01-01T00:00:01Z"),
                    native: None,
                }
            }),
            coverage: StateSourceCoverage::collected("waits".into(), 0),
            rows: None,
        }
    }

    #[test]
    fn counter_capture_source_matrix_enforces_valid_dataset_pool_and_target_combinations() {
        let db = CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None));
        let shared = CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        });

        assert_eq!(
            frame(db.clone(), false).capture_source(MssqlDataset::WaitCounters),
            Some(WAIT_COUNTERS_CAPTURE_SOURCE)
        );
        assert_eq!(frame(db.clone(), true).capture_source(MssqlDataset::WaitCounters), None);
        assert_eq!(frame(db, false).capture_source(MssqlDataset::MemoryFailures), None);
        assert_eq!(
            frame(shared.clone(), false).capture_source(MssqlDataset::WaitCounters),
            Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE)
        );
        assert_eq!(
            frame(shared.clone(), true).capture_source(MssqlDataset::WaitCounters),
            Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE)
        );
        assert_eq!(
            frame(shared.clone(), false).capture_source(MssqlDataset::MemoryFailures),
            Some(SHARED_MEMORY_FAILURES_CAPTURE_SOURCE)
        );
        assert_eq!(frame(shared, true).capture_source(MssqlDataset::MemoryFailures), None);
    }
}
