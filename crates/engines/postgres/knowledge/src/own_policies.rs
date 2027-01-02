//! What PostgreSQL answers about itself, without a scan or a saved read.

use crate::family::{self, connection_limit_words, replica_view};
use crate::{
    analysis_policy, connection_outcomes, memory, replication, request_policy, scan_sources, sql_lint, timescale,
    wait_policy,
};
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, DashboardPolicy, NoReplication, OwnEngine, OwnPolicies, ReplicationPolicy,
    ReplicationRows, SettingPolicy, is_named_after,
};
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_check_kit::replication::LagAdvice;
use culprit_check_kit::worker_queue::WorkerPressureWords;
use culprit_model::{message, reports::dashboard::TileStatus};

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &analysis_policy::ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: analysis_policy::EVIDENCE_POLICY,
        sources: &scan_sources::SCAN_SOURCES,
        editor_catalog: Some(family::catalog::EDITOR_CATALOG),
        sql_lint: &sql_lint::CONTRIBUTION,
        wait_rules: &wait_policy::RULES,
        waits: &wait_policy::WAITS,
        history_wording: None,
        partitions: Some(PartitionPolicy::OwnCheck(family::partition_bound::BOUNDS)),
        jobs: Some(&timescale::jobs::JOBS_SECTION),
        generic_sections: || &[],
        cleanup: None,
        worker_pressure: Some(WorkerPressureWords {
            idle: Some(connection_limit_words::idle),
            fix: Some(connection_limit_words::fix),
            queue: None,
        }),
        connection_outcomes: Some(connection_outcomes::profile),
        counters: CounterPolicy {
            owns: None,
            admits: None,
            sharing: CounterSharing::Known(memory::known_counter_property),
        },
        statement_error: None,
        statement_member: None,
        only_in_its_log: Some(|| message!("collection.only_in_log.postgres")),
        replication: Some(ReplicationPolicy {
            owns_view: replication::owns_view,
            own_facts_only: false,
            topology: None,
            known_property: Some(replication::known_property),
            channel: Some(&replication::CHANNEL_TREND),
            advice: LagAdvice {
                stopped: None,
                inspect_slot: Some(culprit_postgres_portable::advice_fragments::family::slot_inspection_sql),
                // Every supported version has pg_stat_replication.replay_lag.
                measures_seconds: Some(|_| true),
            },
            limitations: None,
            rows: Some(ReplicationRows { conditions: replica_view::conditions, describe: replica_view::describe }),
        }),
        settings: SettingPolicy { plain: None, proves: is_named_after },
        requests: Some(request_policy::REQUEST_POLICY),
        dashboard: Some(DashboardPolicy {
            pressure_source: Some(scan_sources::DATABASE_STATS.name),
            connection_source: Some(scan_sources::CONNECTIONS.name),
            no_replication: NoReplication {
                status: TileStatus::Good,
                words: culprit_model::key!("view.dashboard.replication.none_postgres"),
            },
            statistics_warning: None,
        }),
    },
};

#[cfg(test)]
mod tests {
    #[test]
    fn analysis_policy_uses_knowledge_non_config_settings() {
        assert_eq!(super::ENGINE.analysis.non_config_settings, crate::NON_CONFIG_SETTINGS);
    }
}
