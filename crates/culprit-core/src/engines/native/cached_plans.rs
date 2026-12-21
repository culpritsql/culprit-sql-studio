//! Qualify stored plan requests and explain the matching retained statements.

pub trait NativeCachedPlans: Send + Sync {
    fn matches_request(
        &self,
        _provenance: &culprit_mssql::plan_cache::retained::RetainedPlanProvenance,
        _request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> bool {
        false
    }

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

impl dyn NativeCachedPlans {
    pub(crate) fn for_owner(engine: &culprit_model::EngineId) -> &'static dyn NativeCachedPlans {
        super::registry::builtin().select(engine, |entry| entry.cached_plans())
    }
}
