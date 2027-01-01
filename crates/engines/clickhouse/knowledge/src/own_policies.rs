//! What ClickHouse answers about itself, without a scan or a saved read.

use crate::{analysis_policy, reads, request_policy, sql_lint, wait_policy};
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, OwnEngine, OwnPolicies, SettingPolicy, is_named_after,
};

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
        requests: Some(request_policy::REQUEST_POLICY),
        // The health of its parts and replicas fills both tiles.
        dashboard: None,
    },
};
