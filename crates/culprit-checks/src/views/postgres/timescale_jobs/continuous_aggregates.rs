use super::*;

pub(super) fn entry(
    row: &culprit_core::Observation,
    point: &TimescaleContinuousAggregate,
    dialect: &dyn culprit_core::dialect::Dialect,
) -> JobEntry {
    let mut metrics = vec![
        Metric::said_text(culprit_core::key!("view.jobs.metric.observed_at"), &point.observed_at),
        Metric::said_text(culprit_core::key!("view.jobs.metric.owner"), &point.owner),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.source"),
            relation(dialect, &point.source_hypertable),
        ),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.materialization"),
            relation(dialect, &point.materialization_hypertable),
        ),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.query_mode"),
            t!("view.jobs.continuous_aggregates.mode", materialized = point.materialized_only.to_string()),
        ),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.compression"),
            boolean(point.compression_enabled),
        ),
    ];
    if let Some(granular) = point.granular_refresh_enabled {
        metrics
            .push(Metric::said_text(culprit_core::key!("view.jobs.continuous_aggregates.granular"), boolean(granular)));
    }
    if let Some(materialization) = &point.materialization {
        metrics.push(Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.boundary"),
            &materialization.boundary,
        ));
        if let Some(freshness) = point.freshness_description() {
            metrics.push(Metric::said_text(culprit_core::key!("view.jobs.continuous_aggregates.objective"), freshness));
        }
        if let Some(range) = &materialization.pending {
            metrics.push(Metric::said_text(
                culprit_core::key!("view.jobs.continuous_aggregates.pending"),
                t!("view.jobs.continuous_aggregates.range", from = &range.from, through = &range.through),
            ));
        }
    }
    JobEntry {
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        job_id: None,
        kind: JobEntryKind::ContinuousAggregate,
        title: t!("view.jobs.continuous_aggregates.title", name = relation(dialect, &point.view)),
        explanation: match &point.materialization {
            Some(state) if state.pending.is_some() => t!("view.jobs.continuous_aggregates.changed_range"),
            Some(_) => t!("view.jobs.continuous_aggregates.recorded_boundary"),
            None => t!("view.jobs.continuous_aggregates.explanation"),
        },
        metrics,
        investigation: t!("view.jobs.continuous_aggregates.investigate"),
        verify: t!("view.jobs.continuous_aggregates.verify"),
    }
}
fn relation(dialect: &dyn culprit_core::dialect::Dialect, label: &TimescaleRelationLabel) -> String {
    crate::support::qualified_in(dialect, &label.schema, &label.name)
}
fn boolean(value: bool) -> String {
    t!("view.jobs.continuous_aggregates.boolean", value = value.to_string())
}
