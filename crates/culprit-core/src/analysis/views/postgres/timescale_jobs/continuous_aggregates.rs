use super::{
    JobEntry, JobEntryKind, Metric, Observation, Result, TimescaleContinuousAggregate, TimescaleRelationLabel, t,
};

pub(super) fn entry(
    row: &crate::Observation,
    point: &TimescaleContinuousAggregate,
    dialect: &dyn crate::dialect::Dialect,
) -> Result<JobEntry> {
    let mut metrics = vec![
        Metric::said_text(crate::key!("view.jobs.metric.observed_at"), &point.observed_at),
        Metric::said_text(crate::key!("view.jobs.metric.owner"), &point.owner),
        Metric::said_text(
            crate::key!("view.jobs.continuous_aggregates.source"),
            relation(dialect, &point.source_hypertable),
        ),
        Metric::said_text(
            crate::key!("view.jobs.continuous_aggregates.materialization"),
            relation(dialect, &point.materialization_hypertable),
        ),
        Metric::said_text(
            crate::key!("view.jobs.continuous_aggregates.query_mode"),
            t!("view.jobs.continuous_aggregates.mode", materialized = point.materialized_only.to_string()),
        ),
        Metric::said_text(
            crate::key!("view.jobs.continuous_aggregates.compression"),
            boolean(point.compression_enabled),
        ),
    ];
    if let Some(granular) = point.granular_refresh_enabled {
        metrics.push(Metric::said_text(crate::key!("view.jobs.continuous_aggregates.granular"), boolean(granular)));
    }
    if let Some(materialization) = &point.materialization {
        metrics.push(Metric::said_text(
            crate::key!("view.jobs.continuous_aggregates.boundary"),
            &materialization.boundary,
        ));
        if let Some(freshness) = point.freshness_description() {
            metrics.push(Metric::said_text(crate::key!("view.jobs.continuous_aggregates.objective"), freshness));
        }
        if let Some(range) = &materialization.pending {
            metrics.push(Metric::said_text(
                crate::key!("view.jobs.continuous_aggregates.pending"),
                t!("view.jobs.continuous_aggregates.range", from = &range.from, through = &range.through),
            ));
        }
    }
    JobEntry::from_observation(
        row,
        JobEntryKind::ContinuousAggregate,
        None,
        culprit_model::SectionEntry {
            title: crate::message!("view.jobs.continuous_aggregates.title", name = relation(dialect, &point.view))
                .into(),
            explanation: match &point.materialization {
                Some(state) if state.pending.is_some() => {
                    crate::message!("view.jobs.continuous_aggregates.changed_range")
                }
                Some(_) => crate::message!("view.jobs.continuous_aggregates.recorded_boundary"),
                None => crate::message!("view.jobs.continuous_aggregates.explanation"),
            }
            .into(),
            investigation: vec![crate::message!("view.jobs.continuous_aggregates.investigate").into()],
            verification: vec![crate::message!("view.jobs.continuous_aggregates.verify").into()],
            values: Vec::new(),
        },
        metrics,
    )
}
fn relation(dialect: &dyn crate::dialect::Dialect, label: &TimescaleRelationLabel) -> String {
    crate::analysis::support::qualified_in(dialect, &label.schema, &label.name)
}
fn boolean(value: bool) -> String {
    t!("view.jobs.continuous_aggregates.boolean", value = value.to_string())
}
