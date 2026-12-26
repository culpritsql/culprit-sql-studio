//! Historical baselines, captured plans and runtime measurements.

use super::Mssql;
use crate::engines::{NativeCachedPlans, NativeHistory, NativeQueryHistory};
use culprit_mssql::facts::scan;

impl NativeHistory for Mssql {
    fn apply_baselines(
        &self,
        current: &mut crate::SnapshotDraft,
        previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
        if scan::query_compilation(current).is_none() {
            return;
        }
        let Some(facts) = current.mssql_mut() else { return };
        // Keep the retained baseline if the original report was pruned. The view rechecks its authority.
        for prior in previous {
            if let Some(baseline) = scan::compilation_baseline(&*prior, &prior.sources, (&*prior).into()) {
                facts.compilations_before = Some(baseline);
                return;
            }
        }
    }

    fn baseline_references(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_model::BaselineReference> {
        snapshot.mssql().map(|facts| facts.baseline_references()).unwrap_or_default()
    }

    fn plan_recovery(
        &self,
        baseline: &culprit_model::reports::digest::PlanBaseline,
        current: &crate::SnapshotDraft,
    ) -> culprit_checks::views::verification::PlanRecovery {
        use culprit_checks::views::verification::PlanRecovery;
        match culprit_mssql::plan_replacement::recovery_problem(baseline, current.workload.as_ref(), &current.sources) {
            Some(reason) => PlanRecovery::Unproven(reason),
            None => PlanRecovery::Confirmed,
        }
    }
}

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
