//! Identify original memory-clerk observations without assigning a process or population to an unknown source.
pub mod report;
use super::MSSQL_MEMORY_CLERK_OBJECT;
use culprit_model::{StateSourceCoverage, native_counters::NativeCounterSet};

pub fn memory_clerk_candidate(sample: &NativeCounterSet) -> bool {
    sample.identity.qualifiers.get("native_object").is_some_and(|value| value == MSSQL_MEMORY_CLERK_OBJECT)
        || sample.counters.iter().any(|counter| counter.native_object == MSSQL_MEMORY_CLERK_OBJECT)
        || sample.properties.get("aggregation").is_some_and(|value| value == "clerk-type-name-and-memory-node")
}

pub fn memory_clerk_source_is_valid(source: &StateSourceCoverage) -> bool {
    source.source == crate::read_sources::resources::MEMORY_CLERKS.id && source.is_valid()
}

/// A memory clerk population belongs to the original instance or a qualified
/// current pool. A database label, an unknown member or another engine cannot supply it.
pub fn owns_population(
    target: &culprit_protocol::CollectionTarget,
    pool: Option<&super::pool::MssqlPoolCurrentAuthority>,
) -> bool {
    target.engine() == crate::ID
        && (matches!(target,culprit_protocol::CollectionTarget::Shared(resource)
                if resource.kind==culprit_model::identity::SharedResourceKind::Instance)
            || pool.is_some_and(|authority| authority.native.is_some()))
}
