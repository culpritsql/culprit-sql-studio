//! Explain statements that were kept with their cached plan.

pub trait NativeCachedPlans: Send + Sync {
    /// Whether this engine recognizes a native plan-definition snapshot dataset beyond portable `RetainedPlans`.
    fn accepts_dataset(&self, _dataset: crate::telemetry::SnapshotDataset) -> bool {
        false
    }

    /// Explain a native cached-statement plan definition if recognized by this engine.
    fn explain_statement(
        &self,
        definition: &crate::telemetry::ObjectDefinitionRecord,
        _input: &culprit_mssql::plan_capture::StoredStatement<'_>,
        view: &culprit_checks::plan_presentation::cached::Presentation<
            '_,
            culprit_portable_roster::AnyNativePlan,
            culprit_portable_roster::ExtendedEventsBatch,
        >,
        _engine_id: &culprit_model::EngineId,
    ) -> culprit_model::Result<crate::CachedPlanEntry> {
        view.unsupported(definition)
    }
}

impl NativeCachedPlans for super::Portable {}
