use culprit_model::plan::{ContributionInput, PlanCurrentTypeSchemaView, PlanPageServerIoView, PlanView};
use culprit_model::{Metric, Result, catalog_key, error::SourceRefusal, format, i18n::Message, message, t};

use super::{
    MssqlCurrentTableType, MssqlCurrentTypeIndex, MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus, MssqlPlanFacts,
    PlanPageServerIo, PlanPageServerMetric,
};

const MAX_DISPLAY_TYPES: usize = 3;
const MAX_DISPLAY_COLUMNS: usize = 16;
const MAX_DISPLAY_INDEXES: usize = 4;
const MAX_DISPLAY_INDEX_COLUMNS: usize = 8;

/// Bounded, parameter-joined JSON projection of [`MssqlCurrentTypeSchema`] paired with its [`PlanCurrentTypeSchemaView`].
pub fn project_current_type_schema_json(
    schema: &MssqlCurrentTypeSchema,
    words: &PlanCurrentTypeSchemaView,
) -> serde_json::Value {
    use serde_json::json;
    let available = schema.status == MssqlCurrentTypeSchemaStatus::Available;
    let project_index = |index: &MssqlCurrentTypeIndex| {
        json!({
            "name": index.name,
            "native_type": index.native_type,
            "unique": index.unique,
            "primary_key": index.primary_key,
            "unique_constraint": index.unique_constraint,
            "disabled": index.disabled,
            "hypothetical": index.hypothetical,
            "columns_truncated": index.columns.len() > MAX_DISPLAY_INDEX_COLUMNS,
            "columns": index.columns.iter().take(MAX_DISPLAY_INDEX_COLUMNS).collect::<Vec<_>>(),
        })
    };
    let project_type = |data_type: &MssqlCurrentTableType| {
        json!({
            "schema": data_type.schema,
            "name": data_type.name,
            "parameters": schema
                .parameters
                .iter()
                .filter(|parameter| parameter.user_type_id == data_type.user_type_id)
                .map(|parameter| &parameter.name)
                .collect::<Vec<_>>(),
            "memory_optimized": data_type.memory_optimized,
            "column_count": data_type.columns.len(),
            "columns_truncated": data_type.columns.len() > MAX_DISPLAY_COLUMNS,
            "columns": data_type.columns.iter().take(MAX_DISPLAY_COLUMNS).map(|column| json!({
                "name": column.name,
                "type_schema": column.type_schema,
                "type_name": column.type_name,
                "max_length_bytes": column.max_length,
                "precision": column.precision,
                "scale": column.scale,
                "nullable": column.nullable,
                "collation": column.collation,
            })).collect::<Vec<_>>(),
            "index_count": data_type.indexes.len(),
            "indexes_truncated": data_type.indexes.len() > MAX_DISPLAY_INDEXES,
            "indexes": data_type.indexes.iter().take(MAX_DISPLAY_INDEXES).map(project_index).collect::<Vec<_>>(),
        })
    };
    json!({
        "title": words.title,
        "summary": words.summary,
        "limitations": words.limitations,
        "status": schema.status,
        "observed_at": schema.observed_at,
        "type_count": schema.types.len(),
        "types_truncated": schema.types.len() > MAX_DISPLAY_TYPES,
        "types": schema
            .types
            .iter()
            .take(if available { MAX_DISPLAY_TYPES } else { 0 })
            .map(project_type)
            .collect::<Vec<_>>(),
    })
}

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
        MssqlCurrentTypeSchemaStatus::Restricted => {
            let right = |right: &String| {
                SourceRefusal::MissingRight { rights: vec![right.clone()], every_read_asks: None }.message()
            };
            let mut words = vec![message!("view.plan_type_schema.restricted")];
            words.extend(schema.missing_right.as_ref().map(right));
            Message::paragraph(words).render()
        }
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

#[cfg(test)]
mod tests;
