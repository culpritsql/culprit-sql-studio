//! SQL Server and Azure SQL.

use super::NativeEngineSpec;
use crate::retained_synthesis::collected_evidence::catalogs;
use crate::{
    facts::EngineFact,
    retained_synthesis::collected_evidence::own::{Host, SavedCaptures},
};

mod analysis;
mod catalog;
mod diagnostics;
mod digest;
mod history;
mod operations;
mod sessions;
mod sharing;
pub(crate) mod suspect_pages;

pub(super) struct Mssql;

pub(crate) use culprit_mssql::analysis_policy::ANALYSIS_POLICY;

impl NativeEngineSpec for Mssql {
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
    }

    super::decline_policies! {
        statements: NativeStatementCounters,
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_mssql::catalog::EDITOR_CATALOG)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_mssql_portable::PROFILE)
    }

    fn saved_captures(&self) -> &'static dyn SavedCaptures {
        const CAPTURES: &Host<crate::facts::MssqlFact> = &Host {
            fact: |fact| if let EngineFact::Mssql(own) = fact { Some(own) } else { None },
            dataset: crate::telemetry::NativeDataset::mssql,
        };
        CAPTURES
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mssql::synthesis::catalog_projection::RetainedCatalog::default())
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_mssql::sql_lint::CONTRIBUTION
    }

    fn history_wording(&self) -> Option<culprit_model::workload::HistoryWording> {
        Some(culprit_mssql::query_store::periods::HISTORY_WORDING)
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_mssql::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_mssql::wait_policy::WAITS
    }
}
