//! What the trial engine answers about itself. It has one read and no statistics, so most answers are that it has none.

use crate::{ANALYSIS_POLICY, SCAN_SOURCES, SOURCES};
use culprit_check_kit::{
    evidence::requirements::EvidencePolicy,
    own_policies::{CounterPolicy, DashboardPolicy, OwnEngine, OwnPolicies, SettingPolicy, is_named_after},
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
        },
        sources: &SCAN_SOURCES,
        editor_catalog: None,
        sql_lint: &SqlLintContribution::EMPTY,
        wait_rules: &WaitRules::NONE,
        waits: &WaitPolicy::UNAVAILABLE,
        history_wording: None,
        partitions: None,
        jobs: None,
        generic_sections: || &[],
        cleanup: None,
        worker_pressure: None,
        connection_outcomes: None,
        counters: CounterPolicy { owns: None, admits: None, known_property: None },
        statement_error: None,
        statement_member: None,
        replication: None,
        settings: SettingPolicy { plain: None, proves: is_named_after },
        waits_between_statements: false,
        dashboard: Some(DashboardPolicy::UNREADABLE),
    },
};
