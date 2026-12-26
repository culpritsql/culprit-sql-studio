//! What MySQL and MariaDB answer about themselves, without a scan or a saved read.

use crate::{
    analysis_policy, catalog, checks, connection_limit_words, failure_advice, jobs, operations, reads, replica_view,
    replication, sql_lint, wait_policy,
};
use culprit_check_kit::own_policies::{
    CounterPolicy, DashboardPolicy, NoReplication, OwnEngine, OwnPolicies, ReplicationPolicy, ReplicationRows,
    SettingPolicy, is_named_after,
};
use culprit_check_kit::partition_tail::PartitionPolicy;
use culprit_check_kit::replication::LagAdvice;
use culprit_check_kit::worker_queue::WorkerPressureWords;
use culprit_model::reports::dashboard::TileStatus;

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &analysis_policy::ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: analysis_policy::EVIDENCE_POLICY,
        sources: &reads::sources::SCAN_SOURCES,
        editor_catalog: Some(catalog::EDITOR_CATALOG),
        sql_lint: &sql_lint::CONTRIBUTION,
        wait_rules: &wait_policy::RULES,
        waits: &wait_policy::WAITS,
        history_wording: None,
        partitions: Some(PartitionPolicy::SequenceCapacity(operations::PARTITION_BOUNDS)),
        foreign_key_index_note: Some(culprit_mysql_portable::REQUIRED_FOREIGN_KEY_NOTE),
        jobs: Some(&jobs::JOBS_SECTION),
        generic_sections: || &[],
        cleanup: Some(checks::CLEANUP_CHECK_WORDS),
        worker_pressure: Some(WorkerPressureWords {
            idle: Some(connection_limit_words::idle),
            fix: Some(connection_limit_words::fix),
            queue: None,
        }),
        connection_outcomes: Some(operations::connection_outcome_profile),
        counters: CounterPolicy {
            owns: Some(reads::native::operational::claims_mysql_counter_set),
            admits: None,
            known_property: None,
            samples_space: false,
        },
        statement_error: Some(failure_advice::shared_error_label),
        statement_member: None,
        replication: Some(ReplicationPolicy {
            owns_view: |name| name == replication::CHANNEL_ROW,
            own_facts_only: false,
            topology: None,
            known_property: Some(replication::known_property),
            channel: Some(&replication::CHANNEL_TREND),
            advice: LagAdvice {
                stopped: Some(checks::stopped_replica_advice),
                inspect_slot: None,
                measures_seconds: None,
            },
            limitations: None,
            rows: Some(ReplicationRows { conditions: replica_view::conditions, describe: replica_view::describe }),
        }),
        settings: SettingPolicy { plain: None, proves: is_named_after },
        waits_between_statements: false,
        dashboard: Some(DashboardPolicy {
            pressure_source: Some(reads::sources::GLOBAL_STATUS.name),
            connection_source: Some(reads::sources::CONNECTIONS.name),
            no_replication: NoReplication {
                status: TileStatus::Good,
                words: culprit_model::key!("view.dashboard.replication.none_mysql"),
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
