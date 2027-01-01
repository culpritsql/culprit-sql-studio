//! Finds what an engine answers about itself. The answers are in the engine's own Knowledge.

use culprit_check_kit::engine_policy::AnalysisPolicies;
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, OwnEngine, OwnPolicies, SettingPolicy, is_named_after,
};
use culprit_check_kit::{sql_lint::SqlLintContribution, wait_policy::WaitPolicy};
use culprit_model::{EngineId, OwnerWalkResult, RosterBuildError};
use culprit_protocol::scan_sources::{OptionalSources, ScanSources};
use culprit_protocol::wait_semantics::WaitRules;
use std::sync::OnceLock;

culprit_knowledge_roster::engine_policies!(static ENGINES);

struct Registry {
    entries: Vec<&'static OwnEngine>,
    policies: AnalysisPolicies,
}

fn builtin() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Registry::new(ENGINES.iter().copied()).expect("native engine registrations must have unique IDs")
    })
}

impl Registry {
    fn new(engines: impl Iterator<Item = &'static OwnEngine>) -> Result<Self, RosterBuildError> {
        let entries: Vec<_> = engines.collect();
        let policies = AnalysisPolicies::new(entries.iter().map(|own| own.analysis))?;
        Ok(Self { entries, policies })
    }

    fn entries(&self) -> impl Iterator<Item = &'static OwnEngine> + '_ {
        self.entries.iter().copied()
    }

    fn find(&self, id: &EngineId) -> Option<&'static OwnEngine> {
        self.entries().find(|own| own.id() == id)
    }

    /// Absence permits generic validation. An ambiguous native claim must fail closed.
    fn claimant(&self, claims: impl Fn(&OwnEngine) -> bool) -> OwnerWalkResult<Option<&'static OwnEngine>> {
        let mut candidates = self.entries().filter(|own| claims(own));
        let first = candidates.next();
        if candidates.next().is_some() { Err(culprit_model::OwnerWalkError::InvalidContext) } else { Ok(first) }
    }
}

pub(super) fn analysis_policies() -> &'static AnalysisPolicies {
    &builtin().policies
}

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
    only_in_its_log: None,
    replication: None,
    settings: SettingPolicy { plain: None, proves: is_named_after },
    requests: None,
    dashboard: None,
};

pub fn own_policies(engine: &EngineId) -> &'static OwnPolicies {
    culprit_model::record_native_lookup();
    builtin().find(engine).map_or(&WITHOUT_CODE, |own| &own.policies)
}

/// The answers of every engine that Culprit has code for.
pub(crate) fn every_engine() -> impl Iterator<Item = &'static OwnPolicies> {
    builtin().entries().map(|own| &own.policies)
}

/// Whose it is. Nobody's may still be valid, but two engines that claim the same must fail.
pub(crate) fn owner_of(claims: impl Fn(&OwnPolicies) -> bool) -> OwnerWalkResult<Option<&'static OwnEngine>> {
    builtin().claimant(|own| claims(&own.policies))
}

/// Whether the engine declares this section of labels and values.
pub(crate) fn owns_generic_section(engine: &OwnPolicies, id: &str) -> bool {
    (engine.generic_sections)().iter().any(|section| section.id == id)
}

/// A section that no engine declares belongs to nobody, so every report may have it.
pub(crate) fn permits_generic_section(engine: &OwnPolicies, id: &str) -> bool {
    owns_generic_section(engine, id) || !every_engine().any(|other| owns_generic_section(other, id))
}

#[cfg(test)]
mod tests {
    use super::ENGINES;
    use super::{EngineId, OwnEngine, OwnPolicies, Registry, RosterBuildError, builtin};
    use culprit_check_kit::engine_policy::EngineAnalysisPolicy;
    use culprit_model::Roster;
    use std::collections::BTreeSet;

    // Adding a shipped portable engine requires an explicit knowledge or portable-only decision.
    const PORTABLE_ONLY: &[EngineId] = &[];

    #[test]
    fn a_custom_owner_has_no_native_catalog() {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.engines().next().unwrap().spec();
        let id = Box::leak(Box::new(EngineId::from_static("fixture-owner")));
        let profile = Box::leak(Box::new(culprit_model::Profile { id, ..*profile }));
        let roster = Roster::new([&*profile], &[]).unwrap();
        let owner = roster.require(id).unwrap();
        assert!(crate::own_policies(&owner.id()).editor_catalog.is_none());
        let captures = crate::retained_synthesis::collected_evidence::captures_of(&owner.id());
        assert!(!captures.catalog_policy().requires_local_owner_without_incarnation);
    }

    #[test]
    fn every_shipped_profile_has_one_classification() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut classified: BTreeSet<_> = builtin().entries().map(|entry| entry.id().clone()).collect();
        for id in PORTABLE_ONLY {
            assert!(classified.insert(id.clone()), "{id} is also native");
        }
        assert_eq!(classified, roster.engines().map(|engine| engine.id()).collect());
    }

    static SEVENTH: EngineId = EngineId::from_static("test-seventh");
    static POLICY: EngineAnalysisPolicy =
        EngineAnalysisPolicy { non_config_settings: &["test_setting"], ..EngineAnalysisPolicy::default_for(&SEVENTH) };

    /// It answers like SQLite, except about its own source.
    static OWN: OwnEngine = OwnEngine {
        analysis: &POLICY,
        policies: OwnPolicies {
            statement_error: Some(|_, error| (error == "test-error").then(|| "seventh".into())),
            ..culprit_sqlite_knowledge::own_policies::ENGINE.policies
        },
    };

    #[test]
    fn one_native_entry_supplies_selection_claims_and_analysis_without_granting_admission() {
        let extended = || ENGINES.iter().copied().chain([&OWN]);
        let registry = Registry::new(extended()).unwrap();
        assert_eq!(registry.entries().last().unwrap().id(), &SEVENTH);
        let label =
            |entry: &OwnEngine| entry.policies.statement_error?(&culprit_sqlite_portable::PROFILE, "test-error");
        let claimant = registry.claimant(|entry| label(entry).as_deref() == Some("seventh")).ok().flatten().unwrap();
        assert_eq!(claimant.id(), &SEVENTH);
        let shipped = culprit_portable_roster::builtin_roster();
        assert!(shipped.require(&SEVENTH).is_err());
        assert!(builtin().find(&SEVENTH).is_none());
        let base = shipped.engines().next().unwrap().spec();
        let profile = Box::leak(Box::new(culprit_model::Profile { id: &SEVENTH, ..*base }));
        let request = Roster::new([&*profile], &[]).unwrap();
        let admitted = request.require(&SEVENTH).unwrap();
        assert_eq!(registry.policies.non_config_settings_for(admitted), ["test_setting"]);
        assert!(request.require(ENGINES[0].id()).is_err());
    }

    #[test]
    fn duplicate_ids_and_ambiguous_source_claims_are_distinct_from_absence() {
        let repeated = Registry::new([ENGINES[0], ENGINES[0]].into_iter());
        assert!(matches!(repeated, Err(RosterBuildError::DuplicateId(id)) if &id == ENGINES[0].id()));
        assert!(matches!(builtin().claimant(|_| false), Ok(None)));
        assert!(builtin().claimant(|_| true).is_err());
    }

    #[test]
    fn a_mixed_counter_set_is_invalid_during_owner_collection_even_before_sample_validation() {
        use culprit_model::{
            MeasurementScope, OwnerVisitor, OwnerWalkError,
            identity::NativeIdentity,
            native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        };

        let scope = MeasurementScope::Server;
        let counters = NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new("sample"),
            scope,
            counters: vec![NativeCounterSample::gauge(
                "active",
                1,
                CounterUnit::Count,
                scope,
                "sys.dm_os_schedulers",
                "active",
            )],
            properties: Default::default(),
        };
        let mut observation = crate::Observation::sample(
            "independent",
            counters.key().unwrap(),
            crate::ObservationBody::CounterSet(Box::new(counters)),
        );
        let owners = OwnerVisitor::collect(&observation).unwrap();
        assert_eq!(owners.owners(), &[culprit_portable_roster::engine_ids::MSSQL]);
        observation.source = culprit_mysql_knowledge::thread_pool::MARIADB_THREAD_POOL_GROUPS.into();
        assert!(matches!(OwnerVisitor::collect(&observation), Err(OwnerWalkError::InvalidContext)));
        assert!(!observation.is_valid_sample());
    }
}
