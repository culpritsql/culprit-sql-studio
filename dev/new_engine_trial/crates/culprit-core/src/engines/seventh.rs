//! The new engine trial. It says which sources it reads, and has nothing else of its own for any native policy.

pub(super) struct Seventh;

pub(crate) use culprit_seventh_knowledge::ANALYSIS_POLICY;

impl super::NativeScan for Seventh {
    fn sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources {
        &culprit_seventh_knowledge::SCAN_SOURCES
    }
}

impl super::NativeEngineSpec for Seventh {
    super::provide_policies! { scan: NativeScan }

    super::decline_policies! {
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
        sections: NativeSections,
        session_census: NativeCensus,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        source_vocabulary: NativeSourceVocabulary,
        statements: NativeStatementCounters,
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        None
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        None
    }

    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    fn saved_captures(&self) -> &'static dyn crate::retained_synthesis::collected_evidence::own::SavedCaptures {
        &crate::retained_synthesis::collected_evidence::own::SharedCaptures
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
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
