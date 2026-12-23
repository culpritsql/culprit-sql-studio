//! Historical baselines, captured plans and runtime measurements.

use super::Mssql;
use crate::engines::{NativeCachedPlans, NativeHistory, NativeQueryHistory};

impl NativeHistory for Mssql {
    fn apply_baselines(
        &self,
        current: &mut crate::SnapshotDraft,
        previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
        // Compilation counters are query-global. Use one original read, never a sum of population copies.
        if crate::facts::mssql::query_compilation(current).is_none() {
            return;
        }
        let Some(facts) = current.mssql_mut() else { return };
        // Keep the retained baseline if the original report was pruned. The view rechecks its authority.
        for prior in previous {
            if let Some(baseline) = crate::telemetry::compilation_baseline_from_snapshot(&prior) {
                facts.compilations_before = Some(baseline);
                return;
            }
        }
    }

    fn baseline_references(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_model::BaselineReference> {
        use culprit_model::{BaselinePurpose, BaselineReference};
        let Some(facts) = snapshot.mssql() else { return Vec::new() };
        let escalations = facts
            .escalations_before
            .as_ref()
            .map(|b| BaselineReference::new(BaselinePurpose::Escalations, &b.taken_at, b.reference.as_ref()));
        let compilations = facts
            .compilations_before
            .as_ref()
            .and_then(|b| b.reference.as_ref())
            .map(|scan| BaselineReference::new(BaselinePurpose::Compilation, &scan.taken_at, Some(scan)));
        let contention = facts
            .contention_before
            .as_ref()
            .map(|b| BaselineReference::new(BaselinePurpose::Contention, &b.taken_at, b.reference.as_ref()));
        escalations.into_iter().chain(compilations).chain(contention).collect()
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

    fn episode_interval(
        &self,
        episode: &crate::telemetry::DiagnosticEpisode,
    ) -> Option<culprit_model::time::TelemetryInterval> {
        use crate::telemetry::{
            DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticSignal, DiagnosticSourceKind,
        };
        use culprit_protocol::TelemetryRange;
        if let (
            DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Mssql(native), .. },
            DiagnosticPopulation::Source {
                source: DiagnosticSourceKind::QueryHistory,
                range: TelemetryRange::NativeInterval { interval },
            },
        ) = (&episode.signal, &episode.scope.population)
            && native.query_history().is_some()
        {
            Some(interval.clone())
        } else {
            None
        }
    }
}

impl NativeCachedPlans for Mssql {
    fn matches_request(
        &self,
        provenance: &culprit_mssql::plan_cache::retained::RetainedPlanProvenance,
        request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> bool {
        provenance.matches_request(request)
    }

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
                #[cfg(any(test, feature = "native-plan-codecs"))]
                {
                    view.scope
                        .require_codec(engine_id, culprit_mssql_portable::plan::CODEC_SHOWPLAN_XML.tag)
                        .map_err(|refusal| culprit_plans::PlanReadError::from(refusal).into_error())?;
                    native.parse_for_report()?.map(crate::facts::mssql::bind_plan).transpose()
                }
                #[cfg(not(any(test, feature = "native-plan-codecs")))]
                Err(culprit_model::EngineRefusal::ParserNotInstalled { id: engine_id.clone() }.into())
            },
        )
    }
}
