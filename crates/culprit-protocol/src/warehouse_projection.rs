//! Projections of already authenticated native read inputs. These hooks grant no source or store access.
use crate::WindowNativeClock;

/// Bind a native replay service to already configured, authenticated read infrastructure.
pub trait WarehouseReplay<Reader, Recovery, Contract>: Send + Sync {
    type Service;

    fn bind(
        &self,
        roster: std::sync::Arc<culprit_model::Roster>,
        reader: Reader,
        recovery: Recovery,
        contract: Contract,
    ) -> Self::Service;
}

/// Composition selects the concrete Protocol incident and window report instantiations and their native leaves.
pub trait WarehouseIncidentReplies {
    type IncidentReport;
    type WindowReport;
    type Plan;
    type Collection;
}

/// The original observation that can qualify a companion read. Selection never authenticates the companion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarehousePrimary {
    PageWaits,
    MaintenanceProgress,
    QueryCompilation,
    CacheEntryMemory,
    QueryRuntime,
    CachedStatements,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationalWindowRead {
    RequestGrants,
    SessionMemory,
    CompletedSpills,
}

/// The native owner decides how a captured row or clock contributes to a portable window.
pub trait WarehouseProjection: Send + Sync {
    type Source;
    type Row;
    type Dataset;
    type Schema;

    fn native_clock(&self, source: &Self::Source) -> WindowNativeClock;
    fn operational_read(&self, dataset: Self::Dataset) -> Option<OperationalWindowRead>;
    fn spill_definitions(&self, dataset: Self::Dataset) -> bool;
    fn append_schema(&self, schema: &mut Self::Schema, dataset: Self::Dataset, row: &Self::Row);
}
