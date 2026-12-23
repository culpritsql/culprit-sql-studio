//! Physical SQL Server capture declarations. Workspace binds the host's selector and
//! subjects, and the driver charges session setup when the read excludes that work.
use crate::{platform, read_sources};
use culprit_protocol::CollectionBudget;

mod declared;
mod guard;
pub mod limits;
pub use declared::{CaptureRead, DECLARED, Reader, Selects};
pub use guard::GuardedRead;

/// Source limits count the native queries before session setup. Inclusive limits
/// already constrain the complete request, including the driver's session batch.
#[derive(Clone, Copy)]
pub enum CaptureLimit {
    Source(fn(&CollectionBudget) -> CollectionBudget),
    Inclusive(fn(&CollectionBudget) -> CollectionBudget),
}

#[derive(Clone, Copy)]
pub struct NativeRecipe {
    pub id: &'static str,
    pub version: u32,
    pub editions: &'static [i64],
    pub limit: CaptureLimit,
    pub guard: Option<GuardedRead>,
}

impl NativeRecipe {
    const fn new(id: &'static str, version: u32) -> Self {
        Self { id, version, editions: &[], limit: CaptureLimit::Inclusive(Clone::clone), guard: None }
    }
    const fn declared(recipe: read_sources::Recipe) -> Self {
        Self::new(recipe.id, recipe.version)
    }
    const fn guarded(mut self, read: GuardedRead) -> Self {
        self.guard = Some(read);
        self
    }
    const fn on_editions(mut self, editions: &'static [i64]) -> Self {
        self.editions = editions;
        self
    }
    const fn bounded(mut self, limit: CaptureLimit) -> Self {
        self.limit = limit;
        self
    }

    /// Discovery already has a native platform. A collection still needs admission
    /// on the actual source before any of its evidence can be published.
    pub fn advertised_on(&self, edition: i64) -> bool {
        self.editions.is_empty() || self.editions.contains(&edition)
    }
}

const SUSPECT_RECIPE: crate::declared_read::CaptureRecipe<crate::suspect_pages::SuspectPages> =
    crate::suspect_pages::READ.recipe;
const SUSPECT_EDITIONS: &[i64] = &{
    let mut editions = [0; SUSPECT_RECIPE.editions.len()];
    let mut index = 0;
    while index < editions.len() {
        editions[index] = SUSPECT_RECIPE.editions[index] as i64;
        index += 1;
    }
    editions
};

pub const QUERY_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::query_store::QUERY_HISTORY_RECIPE)
    .bounded(limits::QUERY_HISTORY)
    .guarded(GuardedRead::QueryHistory);
pub const RESOURCE_HISTORY: NativeRecipe = NativeRecipe::declared(read_sources::resources::RESOURCE_HISTORY_RECIPE)
    .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(limits::RESOURCE_HISTORY)
    .guarded(GuardedRead::ResourceHistory);
pub const MANAGED_INSTANCE_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::MANAGED_INSTANCE_RESOURCE_HISTORY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_MANAGED_INSTANCE])
        .bounded(limits::MANAGED_INSTANCE);
pub const POOL_RESOURCE_HISTORY: NativeRecipe =
    NativeRecipe::declared(read_sources::resources::POOL_RESOURCE_HISTORY_RECIPE)
        .on_editions(&[platform::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(limits::RESOURCE_HISTORY)
        .guarded(GuardedRead::PoolResourceHistory);
pub const DEADLOCK_HISTORY: NativeRecipe = NativeRecipe::new("mssql.deadlock-history", 4)
    .bounded(limits::DATABASE_DEADLOCKS)
    .guarded(GuardedRead::DeadlockHistory);
pub const SYSTEM_HEALTH_DEADLOCKS: NativeRecipe = NativeRecipe::new("mssql.system-health-deadlocks", 3)
    .on_editions(platform::INSTANCE_RESOURCE_EDITIONS)
    .bounded(limits::SHARED_DEADLOCKS)
    .guarded(GuardedRead::SystemHealthDeadlocks);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::EngineEdition;

    #[test]
    fn advertised_platforms_match_the_capabilities_of_their_native_owners() {
        let declared = |id| DECLARED.iter().find(|read| read.id == id).unwrap().native();
        let workers = declared("mssql.worker-starvation");
        let pool_settings = declared("mssql.resource-pool-settings");
        for code in [1, 2, 3, 4, 5, 6, 8, 11, 99] {
            let edition = EngineEdition::from_native(code).unwrap();
            for recipe in [
                declared("mssql.tables"),
                declared("mssql.index-operations"),
                workers,
                declared("mssql.cleanup"),
                declared("mssql.current-execution-profile"),
            ] {
                assert_eq!(recipe.advertised_on(code), edition.supports_catalog(), "{} [{code}]", recipe.id);
            }
            assert_eq!(declared("mssql.database-performance-counters").advertised_on(code), edition.is_boxed());
            assert_eq!(
                declared("mssql.suspect-pages").advertised_on(code),
                SUSPECT_RECIPE.editions.contains(&(code as u32))
            );
            assert_eq!(declared("mssql.instance-activity").advertised_on(code), edition.supports_instance());
            assert_eq!(declared("mssql.memory-failures").advertised_on(code), edition.is_managed());
            assert_eq!(pool_settings.advertised_on(code), edition.is_azure_database());
            assert_eq!(MANAGED_INSTANCE_RESOURCE_HISTORY.advertised_on(code), edition.is_managed_instance());
            assert_eq!(
                declared("mssql.blocking").advertised_on(code),
                matches!(code, platform::ENGINE_EDITION_ENTERPRISE | platform::ENGINE_EDITION_AZURE_SQL_DATABASE)
            );
        }
    }
}
