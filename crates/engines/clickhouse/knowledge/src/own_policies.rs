//! What ClickHouse answers about itself, without a scan or a saved read.

use crate::{analysis_policy, reads, sql_lint, wait_policy};
use culprit_check_kit::own_policies::{CounterPolicy, OwnEngine, OwnPolicies, SettingPolicy, is_named_after};

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &analysis_policy::ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: analysis_policy::EVIDENCE_POLICY,
        sources: &reads::SCAN_SOURCES,
        editor_catalog: Some(reads::EDITOR_CATALOG),
        sql_lint: &sql_lint::CONTRIBUTION,
        wait_rules: &wait_policy::RULES,
        waits: &wait_policy::WAITS,
        history_wording: Some(reads::HISTORY_WORDING),
        partitions: None,
        foreign_key_index_note: None,
        jobs: None,
        generic_sections: || &[],
        cleanup: None,
        worker_pressure: None,
        connection_outcomes: None,
        counters: CounterPolicy { owns: None, admits: None, known_property: None, samples_space: false },
        statement_error: None,
        statement_member: None,
        replication: None,
        settings: SettingPolicy { plain: None, proves: is_named_after },
        waits_between_statements: false,
        // The health of its parts and replicas fills both tiles.
        dashboard: None,
    },
};
