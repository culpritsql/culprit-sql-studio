//! What the trial engine answers about itself. It has one read and no statistics, so most answers are that it has none.

use crate::{ANALYSIS_POLICY, SCAN_SOURCES, SOURCES};
use culprit_check_kit::{
    evidence::requirements::EvidencePolicy,
    own_policies::{
        CounterPolicy, CounterSharing, DashboardPolicy, OwnEngine, OwnPolicies, SettingPolicy, is_named_after,
    },
    sql_lint::SqlLintContribution,
    wait_policy::WaitPolicy,
};
use culprit_protocol::wait_semantics::WaitRules;

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: EvidencePolicy {
            declared: SOURCES,
            settings_sources: &[],
            operational_sources: &[],
            per_node_index_usage_source: None,
            counts_cancelled_runs: false,
            plan_cache_source: None,
            room_for_requests: None,
        },
        sources: &SCAN_SOURCES,
        editor_catalog: None,
        sql_lint: &SqlLintContribution {
            auto_generated_column_keywords: &[],
            volatile_default_functions: &[],
            type_aliases: &[],
            type_spec_aliases: &[],
            non_column_add_keywords: &[],
            alter_add_index_modifiers: &[],
            alter_add_index_keywords: &[],
            column_type_terminators: &[],
            transaction_begin_keywords: &[],
            supports_bare_column_type_alter: false,
            supports_modify_change_column: false,
            fk_trailing_keywords: &[],
            forbids_online_index_in_transaction: false,
            fix_refreshes_statistics: None,
            statement_rules: &[],
            alter_table_rules: &[],
        },
        wait_rules: &WaitRules::NONE,
        waits: &WaitPolicy::UNAVAILABLE,
        history_wording: None,
        partitions: None,
        jobs: None,
        generic_sections: || &[],
        cleanup: None,
        worker_pressure: None,
        connection_outcomes: None,
        counters: CounterPolicy { owns: None, admits: None, sharing: CounterSharing::Known(|_| false) },
        statement_error: None,
        statement_member: None,
        only_in_its_log: None,
        replication: None,
        settings: SettingPolicy { plain: None, proves: is_named_after },
        requests: None,
        dashboard: Some(DashboardPolicy::UNREADABLE),
    },
};
