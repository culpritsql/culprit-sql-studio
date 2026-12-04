use culprit_model::plan::{ContributionInput, PlanCurrentTypeSchemaView, PlanPageServerIoView, PlanView};
use culprit_model::{Metric, Result, catalog_key, format, t};

use super::{
    MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus, MssqlPlanFacts, PlanPageServerIo, PlanPageServerMetric,
};

pub(super) fn contribute(
    input: ContributionInput<'_>,
    native: Option<&MssqlPlanFacts>,
    view: &mut PlanView,
) -> Result<()> {
    if input.plan.engine != crate::ID || *input.policy.id != crate::ID {
        return Err(super::invalid_data());
    }
    let Some(native) = native else { return Ok(()) };
    view.current_type_schema = native.current_type_schema.as_deref().and_then(explain_schema);
    for node in &mut view.nodes {
        if let Some(io) = native.page_server_io.get(&node.id) {
            node.page_server_io = Some(explain_io(io));
        }
    }
    Ok(())
}

fn explain_schema(schema: &MssqlCurrentTypeSchema) -> Option<PlanCurrentTypeSchemaView> {
    if !schema.is_valid() {
        return None;
    }
    let summary = match schema.status {
        MssqlCurrentTypeSchemaStatus::Available => t!(
            "view.plan_type_schema.available",
            n = schema.types.len(),
            count = format::count(schema.types.len() as f64),
            at = &schema.observed_at
        ),
        MssqlCurrentTypeSchemaStatus::Restricted => t!("view.plan_type_schema.restricted"),
        MssqlCurrentTypeSchemaStatus::NotCollected => t!("view.plan_type_schema.not_collected"),
        MssqlCurrentTypeSchemaStatus::Oversized => t!("view.plan_type_schema.oversized"),
        MssqlCurrentTypeSchemaStatus::Changed => t!("view.plan_type_schema.changed"),
    };
    Some(PlanCurrentTypeSchemaView {
        title: t!("view.plan_type_schema.title"),
        summary,
        limitations: vec![t!("view.plan_type_schema.limit.current")],
    })
}

fn explain_io(io: &PlanPageServerIo) -> Box<PlanPageServerIoView> {
    if !io.is_valid() {
        return Box::new(PlanPageServerIoView {
            metrics: vec![],
            limitations: vec![t!("view.plan_page_server_io.invalid")],
        });
    }
    let mut limitations = vec![t!("view.plan_page_server_io.limit.recorded")];
    if !io.issues.is_empty() {
        limitations.push(t!("view.plan_page_server_io.limit.partial"));
    }
    Box::new(PlanPageServerIoView {
        metrics: vec![
            metric(io, PlanPageServerMetric::Reads, catalog_key!("view.plan_page_server_io.reads")),
            metric(io, PlanPageServerMetric::ReadAheads, catalog_key!("view.plan_page_server_io.read_aheads")),
            metric(io, PlanPageServerMetric::LobReads, catalog_key!("view.plan_page_server_io.lob_reads")),
            metric(io, PlanPageServerMetric::LobReadAheads, catalog_key!("view.plan_page_server_io.lob_read_aheads")),
        ],
        limitations,
    })
}

fn metric(io: &PlanPageServerIo, metric: PlanPageServerMetric, key: culprit_model::i18n::CatalogKey<'_>) -> Metric {
    Metric::said_text(
        key,
        io.value(metric).map_or_else(|| t!("view.plan_page_server_io.unknown"), |value| format::digits(value.into())),
    )
}
