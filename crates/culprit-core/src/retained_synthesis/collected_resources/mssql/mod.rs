pub(super) mod cache_entry_memory;
pub(super) mod compilation;
pub(super) mod completed_spills;
pub(super) mod labelled_sections;
pub(super) mod page_followup;
pub mod page_server_reads;
pub(super) mod page_waits;
pub(super) mod statement_grants;

use crate::{facts::EngineFact, telemetry::ObjectDefinitionFact};
use culprit_protocol::own_cached_statements::OwnCachedStatements as _;

pub(in crate::retained_synthesis) fn retained_plan_incident(
    definition: &crate::telemetry::ObjectDefinitionRecord,
    source: &crate::telemetry::CollectionDescription,
    answer: &culprit_mssql::source_read::relational_input::RelationalInputAnswer,
    roster: &culprit_model::Roster,
) -> culprit_model::Result<culprit_protocol::derived_diagnosis::explanation::IncidentExplanation> {
    let entry = super::cached_plans::captured_plan(source, definition, roster)?;
    let ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)) = &definition.fact else {
        return Err(culprit_model::locate_error!(super::invalid()));
    };
    let Some(statement) = fact.cached_statement(source)? else {
        return Err(culprit_model::locate_error!(super::invalid()));
    };
    let view = entry.plan.as_ref().map(|plan| crate::engines::PlanView::resolve(plan, roster)).transpose()?;
    answer.retained_explanation(&statement, view, entry.limitations)
}
