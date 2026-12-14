//! PostgreSQL reader deadlines apply after the selected read declares its native limits.
use culprit_postgres_knowledge::reads::{activity, native, progress, settings_profile, statement_profile};
use culprit_protocol::CollectionBudget;

const STATEMENT_TIMEOUT_MS: u32 = 1_000;
const TOTAL_TIMEOUT_MS: u32 = 5_000;
const TELEMETRY: CollectionBudget = CollectionBudget {
    statement_timeout_ms: STATEMENT_TIMEOUT_MS,
    total_timeout_ms: TOTAL_TIMEOUT_MS,
    ..CollectionBudget::upper_limits()
};

pub fn activity_budget(requested: &CollectionBudget) -> CollectionBudget {
    activity::data_limits(requested).intersection(&TELEMETRY)
}

pub fn blocking_budget(requested: &CollectionBudget) -> CollectionBudget {
    native::activity::blocking::capture::data_limits(requested).intersection(&TELEMETRY)
}

pub fn current_work_budget(requested: &CollectionBudget) -> CollectionBudget {
    progress::current_work_limits(requested).intersection(&TELEMETRY)
}

pub fn progress_budget(requested: &CollectionBudget) -> CollectionBudget {
    progress::data_limits(requested).intersection(&TELEMETRY)
}

pub fn transaction_metadata_budget(requested: &CollectionBudget) -> CollectionBudget {
    native::transaction_metadata::data_limits(requested).intersection(&TELEMETRY)
}

pub fn readable_secondary_recovery_budget(requested: &CollectionBudget) -> CollectionBudget {
    native::readable_secondary_recovery::acquire::data_limits(requested).intersection(&TELEMETRY)
}

pub fn job_budget(requested: &CollectionBudget) -> CollectionBudget {
    native::jobs::data_limits(requested).intersection(&TELEMETRY)
}

pub fn settings_budget(requested: &CollectionBudget) -> CollectionBudget {
    settings_profile::data_limits(requested).intersection(&TELEMETRY)
}

pub fn statement_budget(requested: &CollectionBudget) -> CollectionBudget {
    statement_profile::data_limits(requested).intersection(&TELEMETRY)
}

pub fn definition_budget(requested: &CollectionBudget) -> CollectionBudget {
    statement_profile::definition_limits(requested).intersection(&TELEMETRY)
}

// An interactive observation can check COPY after the maintenance views return no matching row.
const MAX_LIVE_PROGRESS_QUERIES: u32 = progress::MAX_PROGRESS_QUERIES + 1;

pub fn live_progress_budget() -> CollectionBudget {
    let requested = CollectionBudget::default();
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_LIVE_PROGRESS_QUERIES),
        ..progress::data_limits(&requested)
    }
    .intersection(&TELEMETRY)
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
    fn telemetry_deadlines_apply_to_every_bounded_read_without_widening_a_request() {
        TELEMETRY.validate().unwrap();
        type ReadBudget = fn(&CollectionBudget) -> CollectionBudget;
        let reads: [(ReadBudget, u32); 10] = [
            (activity_budget, 6),
            (blocking_budget, 25),
            (current_work_budget, 8),
            (progress_budget, 11),
            (transaction_metadata_budget, 12),
            (readable_secondary_recovery_budget, 9),
            (job_budget, 9),
            (settings_budget, 6),
            (statement_budget, 6),
            (definition_budget, 6),
        ];
        for (bound, queries) in reads {
            let maximum = bound(&CollectionBudget::upper_limits());
            assert_eq!(maximum.max_queries, queries);
            assert_eq!((maximum.statement_timeout_ms, maximum.total_timeout_ms), (1_000, 5_000));
            let tighter =
                CollectionBudget { statement_timeout_ms: 37, total_timeout_ms: 43, max_queries: 1, ..maximum };
            assert_eq!(bound(&tighter), tighter);
        }
    }

    #[test]
    fn live_progress_keeps_the_extra_query_and_its_original_deadline() {
        let live = live_progress_budget();
        live.validate().unwrap();
        assert_eq!(live.max_queries, 12);
        let captured = progress_budget(&CollectionBudget::default());
        assert_eq!(live, CollectionBudget { max_queries: captured.max_queries + 1, ..captured });
        assert_eq!(live_sessions_budget().total_timeout_ms, culprit_model::limits::OBSERVE_TIMEOUT.as_millis() as u32);
    }
}
