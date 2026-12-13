use crate::reads::{
    Flavor,
    native::{instance, local_context},
};
use crate::thread_pool::MAX_GROUPS;
use culprit_protocol::CollectionBudget;
pub fn supported(platform: &instance::Platform) -> bool {
    platform.flavor == Flavor::Mariadb && local_context::has_mariadb_uid(&platform.version)
}

pub fn budget() -> CollectionBudget {
    CollectionBudget {
        // Seven setup statements, three identity/configuration checks of three statements each, and one group read.
        max_queries: 17,
        max_snapshot_rows: MAX_GROUPS,
        page_rows: MAX_GROUPS,
        page_bytes: 64 * 1024,
        total_bytes: 512 * 1024,
        statement_timeout_ms: 1000,
        total_timeout_ms: 5000,
        ..Default::default()
    }
}

pub fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caller_limits_survive_the_thread_pool_envelope() {
        let strict =
            CollectionBudget { max_queries: 9, max_snapshot_rows: 2, page_rows: 1, total_timeout_ms: 2000, ..budget() };
        assert_eq!(bounded_budget(&strict), strict);
        assert_eq!(bounded_budget(&CollectionBudget::upper_limits()), budget());
    }
}
