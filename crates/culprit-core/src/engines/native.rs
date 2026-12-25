use crate::retained_synthesis::collected_evidence::own::{SavedCaptures, SharedCaptures};
use culprit_model::Engine;
use culprit_protocol::editor::EditorCatalogQueries;

/// The native policies installed for an engine. Resolve this registration at setup
/// and pass only the selected policies to the operation. Inputs and decisions
/// belong to those policies. None has a default here, so a new policy doesn't compile until
/// every engine provides or declines it.
pub trait NativeEngineSpec: Send + Sync {
    fn cached_plans(&self) -> &dyn NativeCachedPlans;
    fn catalog(&self) -> &dyn NativeCatalogPolicy;
    fn checks(&self) -> &dyn NativeChecks;
    fn cleanup(&self) -> &dyn NativeCleanup;
    fn commit_pipeline(&self) -> &dyn NativeCommitPipeline;
    fn diagnostic_inputs(&self) -> &dyn NativeDiagnosticInputs;

    /// Engines with native event or index evidence supply their digest policy here.
    fn digest(&self) -> &dyn NativeDigest;
    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries>;
    fn evidence(&self) -> &dyn NativeCheckEvidence;
    fn history(&self) -> &dyn NativeHistory;
    fn incidents(&self) -> &dyn NativeIncidentReports;
    fn operational(&self) -> &dyn NativeOperationalReports;
    fn pressure(&self) -> &dyn NativePressure;
    fn publication(&self) -> &dyn NativeOperationalPublication;
    fn query_history(&self) -> &dyn NativeQueryHistory;

    /// Portable policy for canonical reconstruction of original native records.
    #[doc(hidden)]
    fn record_profile(&self) -> Option<&'static culprit_model::Profile>;

    /// An owner must explicitly claim its replication views and their native vocabulary.
    fn replication(&self) -> &dyn NativeReplication;
    fn requests(&self) -> &dyn NativeRequests;

    /// Create the native projector for one authenticated set of retained catalogs.
    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection>;
    fn retained_settings(&self) -> &dyn NativeRetainedSettings;
    fn samples(&self) -> &dyn NativeSamples;

    /// What a scan without a server does with each kind of capture.
    fn saved_captures(&self) -> &'static dyn SavedCaptures;
    fn scan(&self) -> &dyn NativeScan;
    fn sections(&self) -> &dyn NativeSections;

    /// Census fields are portable unless this owner supplies native session evidence.
    fn session_census(&self) -> &dyn NativeCensus;

    /// Header-qualified setting observations are independent of plain setting snapshots.
    fn settings(&self) -> Option<&dyn NativeSettings>;
    fn snapshot_redaction(&self) -> &dyn NativeSnapshotRedaction;
    fn source_scope(&self) -> &dyn NativeSourceScope;
    fn source_vocabulary(&self) -> &dyn NativeSourceVocabulary;

    /// Engine-declared DDL lint syntax facts, type aliases, and single-engine rules.
    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution;
    fn statements(&self) -> &dyn NativeStatementCounters;
    fn history_wording(&self) -> Option<culprit_model::workload::HistoryWording>;
    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules;
    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy;
}

mod cached_plans;
mod catalog;
mod census;
mod checks;
mod cleanup;
mod commit_pipeline;
mod diagnostic_inputs;
mod digest;
mod evidence;
mod history;
mod incidents;
mod operational;
mod pressure;
mod publication;
mod query_history;
mod registry;
mod replication;
mod requests;
mod retained_settings;
mod samples;
mod scan;
mod sections;
mod settings;
mod snapshot_redaction;
mod source_scope;
mod statements;
mod vocabulary;
pub use cached_plans::NativeCachedPlans;
pub use catalog::NativeCatalogPolicy;
pub use census::NativeCensus;
pub use checks::NativeChecks;
pub use cleanup::NativeCleanup;
pub use commit_pipeline::{CommitLogIncreases, NativeCommitPipeline};
pub use diagnostic_inputs::{NativeDiagnosticInputs, QualifiedDiagnosticInput};
pub use digest::{DigestEventComparer, NativeDigest, NativeDigestIndexes};
pub use evidence::NativeCheckEvidence;
pub use history::NativeHistory;
pub use incidents::{NativeIncidentReports, RetainedJobContext};
pub use operational::NativeOperationalReports;
pub use pressure::NativePressure;
pub use publication::NativeOperationalPublication;
pub use query_history::{NativePageSummarizer, NativeQueryHistory};
pub use replication::{NativeReplication, ReplicationDetails};
pub use requests::NativeRequests;
pub use retained_settings::{NativeRetainedSettings, PreparedSettings};
pub use samples::NativeSamples;
pub use scan::NativeScan;
pub use sections::NativeSections;
pub use settings::NativeSettings;
pub use snapshot_redaction::{NativeSnapshotRedaction, SharingGap};
pub use source_scope::NativeSourceScope;
pub use statements::{NativeStatementCounters, RetainedStatements};
pub use vocabulary::NativeSourceVocabulary;

pub(super) fn analysis_policies() -> &'static culprit_check_kit::engine_policy::AnalysisPolicies {
    &registry::builtin().policies
}

/// The label of a recorded capability. Branded capabilities identify their own contribution.
pub fn recorded_capability_label(capability: culprit_model::Capability) -> String {
    use culprit_model::Capability;
    let profile = match capability {
        Capability::IntervalHistory | Capability::EstimatedPlans => Some(&culprit_mssql_portable::PROFILE),
        Capability::StatementStats => Some(&culprit_postgres_portable::PROFILE),
        Capability::PerformanceSchema => Some(&culprit_mysql_portable::PROFILE),
        _ => None,
    };
    capability.label_for_profile(profile)
}

pub fn native_spec(engine: Engine) -> &'static dyn NativeEngineSpec {
    native_spec_for_id(&engine.id())
}

/// Dispatch source-native facts for a typed wire owner without reading its portable policy.
pub(crate) fn native_spec_for_id(id: &culprit_model::EngineId) -> &'static dyn NativeEngineSpec {
    culprit_model::record_native_lookup();
    registry::builtin().select(id, |owner| owner)
}

/// Default behavior for an admitted portable engine with no native registration.
pub(super) struct Portable;

impl NativeEngineSpec for Portable {
    super::provide_policies! {
        cached_plans: NativeCachedPlans,
        catalog: NativeCatalogPolicy,
        checks: NativeChecks,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        history: NativeHistory,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        replication: NativeReplication,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        scan: NativeScan,
        sections: NativeSections,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        source_vocabulary: NativeSourceVocabulary,
        statements: NativeStatementCounters,
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        None
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        None
    }

    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    fn saved_captures(&self) -> &'static dyn SavedCaptures {
        &SharedCaptures
    }

    fn settings(&self) -> Option<&dyn NativeSettings> {
        None
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_check_kit::sql_lint::SqlLintContribution::EMPTY
    }

    fn history_wording(&self) -> Option<culprit_model::workload::HistoryWording> {
        None
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_protocol::wait_semantics::WaitRules::NONE
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_check_kit::wait_policy::WaitPolicy::UNAVAILABLE
    }
}

#[cfg(test)]
mod tests {
    use super::native_spec;

    #[test]
    fn a_custom_owner_has_no_native_catalog() {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.engines().next().unwrap().spec();
        let id = Box::leak(Box::new(culprit_model::EngineId::from_static("fixture-owner")));
        let profile = Box::leak(Box::new(culprit_model::Profile { id, ..*profile }));
        let roster = culprit_model::Roster::new([&*profile], &[]).unwrap();
        let owner = roster.require(id).unwrap();
        assert!(native_spec(owner).editor_catalog_queries().is_none());
        assert!(!native_spec(owner).retained_catalog().scope().requires_local_owner_without_incarnation);
    }
}
