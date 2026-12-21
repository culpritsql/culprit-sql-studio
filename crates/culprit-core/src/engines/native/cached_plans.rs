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
    #[allow(private_interfaces)]
    fn explain_statement(
        &self,
        _definition: &crate::telemetry::ObjectDefinitionRecord,
        _input: &crate::telemetry::catalog::BoundPlan<'_>,
        _view: &culprit_checks::plan_presentation::cached::Presentation<
            '_,
            culprit_portable_roster::AnyNativePlan,
            culprit_portable_roster::ExtendedEventsBatch,
        >,
        _engine_id: &culprit_model::EngineId,
        _out: &mut Option<culprit_model::Result<crate::CachedPlanEntry>>,
    ) {
    }
}

impl NativeCachedPlans for super::Portable {}

impl dyn NativeCachedPlans {
    pub(crate) fn for_owner(engine: &culprit_model::EngineId) -> &'static dyn NativeCachedPlans {
        super::registry::builtin().select(engine, |entry| entry.cached_plans())
    }
}
