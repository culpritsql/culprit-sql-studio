//! Selected database counter and suspect-page points both retain the original local database authority.
pub mod reads;
use crate::{
    dataset::MssqlDataset,
    resources::performance::PerformanceRead,
    suspect_pages::{READ, SuspectPageSample},
};
use culprit_model::{NativeIdentity, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, NativeReadContext};

const DATABASE_PERFORMANCE_COUNTERS_CAPTURE_SOURCE: &str = "database-performance-counter-state";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LocalPoint {
    DatabasePerformanceCounters,
    SuspectPages,
}

impl LocalPoint {
    pub fn dataset(self) -> MssqlDataset {
        match self {
            Self::DatabasePerformanceCounters => MssqlDataset::DatabasePerformanceCounters,
            Self::SuspectPages => MssqlDataset::SuspectPages,
        }
    }
    pub fn source(self) -> &'static str {
        match self {
            Self::DatabasePerformanceCounters => crate::read_sources::resources::PERFORMANCE_COUNTERS.id,
            Self::SuspectPages => READ.source.name,
        }
    }
    pub fn capture_source(self) -> &'static str {
        match self {
            Self::DatabasePerformanceCounters => DATABASE_PERFORMANCE_COUNTERS_CAPTURE_SOURCE,
            Self::SuspectPages => crate::suspect_pages::CAPTURE_SOURCE,
        }
    }
    pub fn budget(self, requested: &CollectionBudget) -> CollectionBudget {
        match self {
            Self::SuspectPages => CollectionBudget {
                max_sql_bytes: requested.max_sql_bytes,
                max_plan_bytes: requested.max_plan_bytes,
                ..requested.intersection(&READ.recipe.budget)
            },
            Self::DatabasePerformanceCounters => database_counter_budget(requested),
        }
    }
}

// One profile query, three authority queries at each end, two clocks, pressure, the point and session SET.
pub fn database_counter_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&CollectionBudget {
        max_queries: 12,
        max_snapshot_rows: 1,
        page_rows: 1,
        max_pages: 1,
        page_bytes: 64 * 1024,
        total_bytes: 64 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..CollectionBudget::upper_limits()
    })
}

pub enum LocalPointSample {
    DatabasePerformanceCounters(PerformanceRead),
    SuspectPages(SuspectPageSample),
}

pub struct LocalPointFrame {
    pub context: NativeReadContext,
    pub native_database: NativeIdentity,
    pub coverage: StateSourceCoverage,
    pub sample: Option<LocalPointSample>,
}
