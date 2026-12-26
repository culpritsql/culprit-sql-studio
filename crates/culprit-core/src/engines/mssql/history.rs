//! Captured plans and runtime measurements.

use super::Mssql;
use crate::engines::{NativeCachedPlans, NativeQueryHistory};

impl NativeQueryHistory for Mssql {
    fn accepts_properties(&self, history: &culprit_protocol::QueryHistoryDescription) -> bool {
        culprit_mssql::query_store::page_server_reads::declared_availability(Some(history)).is_ok()
    }

    fn page_reads_match(
        &self,
        row: &crate::telemetry::RuntimeMeasurement,
        history: Option<&culprit_protocol::QueryHistoryDescription>,
    ) -> bool {
        culprit_mssql::query_store::page_server_reads::matches_declaration(row, history)
    }

    fn page_summarizer(&self) -> crate::NativePageSummarizer {
        culprit_mssql::query_store::page_server_reads::retained_summary
    }
}

impl NativeCachedPlans for Mssql {
    fn accepts_dataset(&self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        matches!(
            dataset,
            crate::telemetry::SnapshotDataset::Native(crate::telemetry::NativeDataset::Mssql(
                culprit_mssql_portable::capture::MssqlDataset::CachedDefinitions
            ))
        )
    }

    fn explain_statement(
        &self,
        definition: &crate::telemetry::ObjectDefinitionRecord,
        native: &culprit_mssql::plan_capture::StoredStatement<'_>,
        view: &culprit_checks::plan_presentation::cached::Presentation<
            '_,
            culprit_portable_roster::AnyNativePlan,
            culprit_portable_roster::ExtendedEventsBatch,
        >,
        engine_id: &culprit_model::EngineId,
    ) -> culprit_model::Result<crate::CachedPlanEntry> {
        let (context, statement) = native.statement();
        view.statement(
            definition,
            crate::CachedPlanIdentity::Mssql(context.identity.clone()),
            &statement.payload,
            native.plan(),
            || {
                view.scope
                    .require_codec(engine_id, culprit_mssql_portable::plan::CODEC_SHOWPLAN_XML.tag)
                    .map_err(|refusal| culprit_plans::PlanReadError::from(refusal).into_error())?;
                native.parse_for_report()?.map(crate::facts::mssql::bind_plan).transpose()
            },
        )
    }
}
