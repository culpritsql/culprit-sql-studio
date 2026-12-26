//! What SQLite answers about itself, without a scan or a saved read.

use crate::{analysis_policy, catalog, checks, guidance, reads, sql_lint, wait_policy};
use culprit_check_kit::own_policies::{
    CounterPolicy, DashboardPolicy, NoReplication, OwnEngine, OwnPolicies, SettingPolicy, is_named_after,
};
use culprit_model::reports::dashboard::TileStatus;

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &analysis_policy::ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: analysis_policy::EVIDENCE_POLICY,
        sources: &reads::SCAN_SOURCES,
        editor_catalog: Some(catalog::EDITOR_CATALOG),
        sql_lint: &sql_lint::CONTRIBUTION,
        wait_rules: &wait_policy::RULES,
        waits: &wait_policy::WAITS,
        history_wording: None,
        partitions: None,
        foreign_key_index_note: None,
        jobs: None,
        generic_sections: || &[],
        cleanup: Some(checks::CLEANUP_CHECK_WORDS),
        worker_pressure: None,
        connection_outcomes: None,
        counters: CounterPolicy { owns: None, admits: None, known_property: None, samples_space: false },
        statement_error: None,
        statement_member: None,
        replication: None,
        settings: SettingPolicy { plain: None, proves: is_named_after },
        waits_between_statements: false,
        dashboard: Some(DashboardPolicy {
            pressure_source: None,
            connection_source: None,
            no_replication: NoReplication { status: TileStatus::Good, words: guidance::REPLICATION_EMPTY },
            statistics_warning: None,
        }),
    },
};
