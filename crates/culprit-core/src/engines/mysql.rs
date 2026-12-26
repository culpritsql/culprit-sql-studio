//! MySQL and MariaDB, told apart by the server's product where they differ.

use super::NativeEngineSpec;
use crate::retained_synthesis::collected_evidence::catalogs;

#[cfg(test)]
mod connection_outcome_tests;

pub(super) struct Mysql;

impl NativeEngineSpec for Mysql {
    super::provide_policies! {
        checks: NativeChecks,
        incidents: NativeIncidentReports,
        operational: NativeOperationalReports,
        scan: NativeScan,
        session_census: NativeCensus,
    }

    super::decline_policies! {
        cached_plans: NativeCachedPlans,
        catalog: NativeCatalogPolicy,
        cleanup: NativeCleanup,
        commit_pipeline: NativeCommitPipeline,
        diagnostic_inputs: NativeDiagnosticInputs,
        digest: NativeDigest,
        evidence: NativeCheckEvidence,
        history: NativeHistory,
        pressure: NativePressure,
        publication: NativeOperationalPublication,
        query_history: NativeQueryHistory,
        requests: NativeRequests,
        retained_settings: NativeRetainedSettings,
        samples: NativeSamples,
        sections: NativeSections,
        snapshot_redaction: NativeSnapshotRedaction,
        source_scope: NativeSourceScope,
        statements: NativeStatementCounters,
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_mysql_knowledge::catalog::TableEngines::default())
    }

    fn settings(&self) -> Option<&dyn super::NativeSettings> {
        Some(self)
    }
}

impl super::NativeIncidentReports for Mysql {
    fn missing_read_limitation(
        &self,
        answer: &crate::telemetry::SourceReadAnswer,
    ) -> Option<culprit_model::i18n::Message> {
        matches!(answer, crate::telemetry::SourceReadAnswer::Mysql(_))
            .then(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context)
    }
}

impl super::NativeOperationalReports for Mysql {
    fn explain_local_report(
        &self,
        kind: crate::LocalCaptureAnalysisKind,
        read: &crate::telemetry::VerifiedOperationalRead,
        _context: culprit_protocol::NativeReadContext,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> culprit_model::Result<crate::LocalSnapshotReport> {
        let crate::LocalCaptureAnalysisKind::Mysql(kind) = kind else {
            return Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()));
        };
        kind.report_from_snapshot(read.as_read()).map(crate::LocalSnapshotReport::Mysql)
    }
}

impl super::NativeChecks for Mysql {
    fn configuration<'s>(
        &self,
        source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        source.access().require_owner(culprit_mysql_knowledge::ID)?;
        Ok(Some(Box::new(culprit_mysql_knowledge::checks::ConfigDiagnosis)))
    }
}

impl super::NativeScan for Mysql {
    fn has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mysql};
        match opt_in {
            SessionMemory => mysql::session_memory(snapshot).is_some(),
            NativeFailures => mysql::error_log(snapshot).is_some() || mysql::scheduled_events(snapshot).is_some(),
            RequestMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }
}

impl super::NativeCensus for Mysql {
    fn census_participant_databases<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(crate::telemetry::SessionNativeContext::Mysql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(
        &self,
        row: &crate::telemetry::ActivityObservation,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        if let Some(crate::telemetry::SessionNativeContext::Mysql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields);
        }
    }

    fn project_session_client<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> Option<culprit_checks::views::session_census::client_groups::SessionFacts<'a>> {
        use culprit_checks::views::session_census::client_groups::SessionTimes;
        let context = row.session_context.as_deref()?;
        let crate::telemetry::SessionNativeContext::Mysql(native) = context.native.as_deref()? else {
            return None;
        };
        Some(crate::analysis::views::session_census::build_session_facts(
            row,
            context,
            native.client_database(row.command.as_deref())?,
            SessionTimes::Unavailable,
            None,
        ))
    }
}

impl super::NativeSettings for Mysql {
    fn project(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        culprit_mysql_knowledge::settings::project(format.mysql_flavor()?, observation)
    }

    fn product_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        version: &str,
    ) -> Option<(&'static str, String)> {
        culprit_mysql_knowledge::settings::product_version(format.mysql_flavor()?, version)
    }

    fn product_label(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        if format.mysql_flavor().is_some() {
            culprit_mysql_portable::version::product_label(product, version)
        } else {
            format!("{} {version}", product.label)
        }
    }
}

impl catalogs::CatalogProjection for culprit_mysql_knowledge::catalog::TableEngines {
    fn scope(&self) -> culprit_protocol::synthesis_catalog::CatalogPolicy {
        culprit_mysql_knowledge::catalog::archive::POLICY
    }

    fn project(
        &mut self,
        catalog: &mut catalogs::CatalogContext,
        native: &crate::telemetry::StateSnapshotDescription,
        input: u16,
        original: &crate::evidence::NativeProjection<'_>,
    ) -> culprit_model::Result<()> {
        let Some(database) = original.source().target.database() else {
            catalog.record_partial_catalog_issue();
            return Ok(());
        };
        let projected = self.project_dataset(
            &native.dataset,
            database.database.as_str(),
            catalogs::bindings::catalog_points(original),
            catalogs::bindings::catalog_definitions(original),
        );
        catalog.bind_projection(native.dataset, input, projected)
    }
}
