//! The capture of wait counters keeps its exact owner, its clock and the outcome of its source.
use crate::{activity::WaitSample, resources::pool::MssqlPoolCurrentAuthority};
use culprit_model::StateSourceCoverage;
use culprit_protocol::{CollectionBudget, CollectionTarget, NativeReadContext};

/// Asks for the waits of the database, of the server or of the elastic pool that the request names.
#[derive(Clone, Copy)]
pub struct WaitCounterRequest;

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
const SHARED_WAIT_COUNTERS_CAPTURE_SOURCE: &str = "shared-wait-counter-state";
const WAIT_COUNTERS_CAPTURE_SOURCE: &str = "wait-counter-state";

pub struct CounterFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    pub coverage: StateSourceCoverage,
    pub rows: Vec<WaitSample>,
}

impl CounterFrame {
    /// What the capture calls itself. Only a pool has the authority of one.
    pub fn capture_source(&self) -> Option<&'static str> {
        match (&self.pool, &self.context.target) {
            (Some(_), CollectionTarget::Shared(_)) => Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE),
            (None, CollectionTarget::Shared(_)) => Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE),
            (None, CollectionTarget::Database(_)) => Some(WAIT_COUNTERS_CAPTURE_SOURCE),
            (Some(_), CollectionTarget::Database(_)) | (_, CollectionTarget::ConfiguredConnection(_)) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_protocol::SourcePartition;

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
            rows: Vec::new(),
        }
    }

    #[test]
    fn the_authority_of_a_pool_names_the_capture_and_no_database_has_one() {
        let db = CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None));
        let shared = CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("ns"),
            native: NativeIdentity::new("inst"),
        });

        assert_eq!(frame(db.clone(), false).capture_source(), Some(WAIT_COUNTERS_CAPTURE_SOURCE));
        assert_eq!(frame(db, true).capture_source(), None);
        assert_eq!(frame(shared.clone(), false).capture_source(), Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE));
        assert_eq!(frame(shared, true).capture_source(), Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE));
    }
}
