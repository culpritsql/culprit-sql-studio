//! Finds what an engine answers about itself. The answers are in the engine's own Knowledge.

use super::native::registry;
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, OwnEngine, OwnPolicies, SettingPolicy, is_named_after,
};
use culprit_check_kit::{sql_lint::SqlLintContribution, wait_policy::WaitPolicy};
use culprit_model::{EngineId, OwnerWalkResult};
use culprit_protocol::scan_sources::{OptionalSources, ScanSources};
use culprit_protocol::wait_semantics::WaitRules;

/// An engine that Culprit has no code for, such as one that only a plugin knows.
static WITHOUT_CODE: OwnPolicies = OwnPolicies {
    evidence: EvidencePolicy {
        declared: &[],
        settings_sources: &[],
        operational_sources: &[],
        room_for_requests: None,
        per_node_index_usage_source: None,
        counts_cancelled_runs: false,
        plan_cache_source: None,
    },
    sources: &ScanSources {
        described: &[],
        archive: &[],
        others: &[],
        retained_plans: None,
        query_history: None,
        optional: OptionalSources::NONE,
        in_app: &[],
    },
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
    replication: None,
    settings: SettingPolicy { plain: None, proves: is_named_after },
    requests: None,
    dashboard: None,
};

pub fn own_policies(engine: &EngineId) -> &'static OwnPolicies {
    culprit_model::record_native_lookup();
    registry::builtin().find(engine).map_or(&WITHOUT_CODE, |entry| &entry.own.policies)
}

/// The answers of every engine that Culprit has code for.
pub(crate) fn every_engine() -> impl Iterator<Item = &'static OwnPolicies> {
    registry::builtin().entries().map(|entry| &entry.own.policies)
}

/// Whose it is. Nobody's may still be valid, but two engines that claim the same must fail.
pub(crate) fn owner_of(claims: impl Fn(&OwnPolicies) -> bool) -> OwnerWalkResult<Option<&'static OwnEngine>> {
    Ok(registry::builtin().claimant(|entry| claims(&entry.own.policies))?.map(|entry| entry.own))
}

/// Whether the engine declares this section of labels and values.
pub(crate) fn owns_generic_section(engine: &OwnPolicies, id: &str) -> bool {
    (engine.generic_sections)().iter().any(|section| section.id == id)
}

/// A section that no engine declares belongs to nobody, so every report may have it.
pub(crate) fn permits_generic_section(engine: &OwnPolicies, id: &str) -> bool {
    owns_generic_section(engine, id) || !every_engine().any(|other| owns_generic_section(other, id))
}
