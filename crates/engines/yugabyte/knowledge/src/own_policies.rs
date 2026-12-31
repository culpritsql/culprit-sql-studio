//! What YugabyteDB answers about itself, without a scan or a saved read.

use crate::family::{self, connection_limit_words, replica_view};
use crate::{analysis_policy, request_policy, scan_sources, settings, sql_lint, statements, wait_policy};
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, DashboardPolicy, NoReplication, OwnEngine, OwnPolicies, ReplicationPolicy,
    ReplicationRows, SavedSetting, SettingPolicy, is_named_after,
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
        partitions: Some(PartitionPolicy::SequenceCapacity(family::partition_bound::BOUNDS)),
        jobs: None,
        generic_sections: || &[],
        cleanup: None,
        worker_pressure: Some(WorkerPressureWords {
            idle: Some(connection_limit_words::idle),
            fix: Some(connection_limit_words::fix),
            queue: None,
        }),
        connection_outcomes: None,
        counters: CounterPolicy { owns: None, admits: None, sharing: CounterSharing::Known(|_| false) },
        statement_error: None,
        statement_member: Some(statements::counter_member),
        only_in_its_log: Some(|| message!("collection.only_in_log.yugabyte")),
        replication: Some(ReplicationPolicy {
            owns_view: |_| false,
            own_facts_only: false,
            topology: None,
            known_property: None,
            channel: None,
            advice: LagAdvice {
                stopped: None,
                inspect_slot: Some(culprit_yugabyte_portable::advice_fragments::family::slot_inspection_sql),
                measures_seconds: None,
            },
            limitations: None,
            rows: Some(ReplicationRows { conditions: replica_view::conditions, describe: replica_view::describe }),
        }),
        settings: SettingPolicy {
            plain: Some(|row| settings::project_observation(row).map(SavedSetting::Configured)),
            proves: is_named_after,
        },
        requests: Some(request_policy::REQUEST_POLICY),
        dashboard: Some(DashboardPolicy {
            pressure_source: None,
            connection_source: None,
            no_replication: NoReplication {
                status: TileStatus::Unavailable,
                words: culprit_model::key!("view.dashboard.replication.yugabyte"),
            },
            statistics_warning: None,
        }),
    },
};
