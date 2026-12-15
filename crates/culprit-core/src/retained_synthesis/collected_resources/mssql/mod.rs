pub(super) mod cache_entry_memory;
pub(super) mod compilation;
pub(super) mod compiler_admission;
pub(super) mod completed_spills;
pub(super) mod hyperscale_log_components;
pub(super) mod managed_instance_resources;
pub(super) mod memory_failures;
pub(super) mod page_followup;
pub(super) mod page_waits;
pub(super) mod pool_settings;
pub(super) mod request_memory;
pub(super) mod statement_grants;
pub(super) mod suspect_pages;
pub(super) mod task_space;
pub(super) mod tuning;
pub(super) mod wait_counters;

pub(super) mod instance_resources;

impl crate::telemetry::catalog::BoundPlan<'_> {
    pub(in crate::retained_synthesis) fn retained_plan_incident(
        definition: &crate::telemetry::ObjectDefinitionRecord,
        source: &crate::telemetry::CollectionDescription,
        answer: &culprit_mssql::source_read::relational_input::RelationalInputAnswer,
        roster: &culprit_model::Roster,
    ) -> culprit_model::Result<
        culprit_protocol::derived_diagnosis::explanation::IncidentExplanation<crate::DerivedIncidentQuery>,
    > {
        let (crate::telemetry::catalog::BoundPlan::Statement(statement), entry) =
            super::cached_plans::captured_plan(source, definition, roster)?
        else {
            return Err(culprit_model::locate_error!(super::invalid()));
        };
        let view = entry.plan.as_ref().map(|plan| crate::engines::PlanView::resolve(plan, roster)).transpose()?;
        answer.retained_explanation(&statement, view, entry.limitations)
    }
}
