//! The budgets of the interactive reads, which take longer or ask more than the capture of the same facts.
use culprit_postgres_knowledge::reads::{progress, recipes::Route};
use culprit_protocol::CollectionBudget;

// An interactive observation can check COPY after the maintenance views return no matching row.
const MAX_LIVE_PROGRESS_QUERIES: u32 = progress::LIMIT.max_queries + 1;

pub fn live_progress_budget() -> CollectionBudget {
    let captured = Route::MaintenanceProgress.bounded(&CollectionBudget::default());
    CollectionBudget { max_queries: MAX_LIVE_PROGRESS_QUERIES, ..captured }
}

pub(crate) fn live_sessions_budget() -> CollectionBudget {
    CollectionBudget {
        total_timeout_ms: culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_progress_keeps_the_extra_query_and_its_original_deadline() {
        let live = live_progress_budget();
        live.validate().unwrap();
        assert_eq!(live.max_queries, 12);
        assert_eq!((live.statement_timeout_ms, live.total_timeout_ms), (1_000, 5_000));
        assert_eq!(live_sessions_budget().total_timeout_ms, culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32);
    }
}
