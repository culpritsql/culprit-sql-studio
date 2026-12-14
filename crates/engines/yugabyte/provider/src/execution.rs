//! YSQL’s activity and progress readers use short deadlines within their native read limits.
use culprit_protocol::CollectionBudget;
use culprit_yugabyte_knowledge::reads::{
    activity, progress,
    recipes::{Registration, Route},
};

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

pub fn progress_budget(requested: &CollectionBudget) -> CollectionBudget {
    progress::data_limits(requested).intersection(&TELEMETRY)
}

pub fn native_budget(registration: &Registration) -> CollectionBudget {
    let maximum = CollectionBudget::upper_limits();
    match registration.route {
        Route::Activity => activity_budget(&maximum),
        Route::MaintenanceProgress => progress_budget(&maximum),
        Route::Operational | Route::Snapshot(_) => maximum,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_yugabyte_knowledge::reads::recipes::REGISTRATIONS;

    #[test]
    fn only_activity_and_progress_use_short_telemetry_deadlines() {
        TELEMETRY.validate().unwrap();
        let mut bounded = 0;
        for registration in REGISTRATIONS {
            let limits = native_budget(registration);
            let queries = match registration.route {
                Route::Activity => 8,
                Route::MaintenanceProgress => 10,
                Route::Operational | Route::Snapshot(_) => {
                    assert_eq!(limits, CollectionBudget::upper_limits());
                    continue;
                }
            };
            bounded += 1;
            assert_eq!(limits.max_queries, queries);
            assert_eq!((limits.statement_timeout_ms, limits.total_timeout_ms), (1_000, 5_000));
        }
        assert_eq!(bounded, 2);
    }

    #[test]
    fn tighter_ysql_request_deadlines_and_native_limits_survive_reader_setup() {
        let requested = CollectionBudget {
            statement_timeout_ms: 37,
            total_timeout_ms: 43,
            max_queries: 1,
            max_snapshot_rows: 1,
            page_rows: 1,
            ..CollectionBudget::default()
        };
        assert_eq!(activity_budget(&requested), requested);
        assert_eq!(progress_budget(&requested), requested);
    }
}
