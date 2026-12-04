use super::*;

pub(super) fn entry(row: &culprit_core::Observation, point: &TimescaleContinuousAggregate) -> JobEntry {
    let mut metrics = vec![
        Metric::said_text(culprit_core::key!("view.jobs.metric.observed_at"), &point.observed_at),
        Metric::said_text(culprit_core::key!("view.jobs.metric.owner"), &point.owner),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.source"),
            relation(&point.source_hypertable),
        ),
        Metric::said_text(
            culprit_core::key!("view.jobs.continuous_aggregates.materialization"),
            relation(&point.materialization_hypertable),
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
        title: t!("view.jobs.continuous_aggregates.title", name = relation(&point.view)),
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
fn relation(label: &TimescaleRelationLabel) -> String {
    let id = culprit_core::Engine::Postgres;
    let roster = culprit_core::Roster::new([id]).expect("the Timescale owner is a built-in engine");
    let owner = roster.require(&id).expect("the Timescale owner is registered");
    crate::support::qualified_in(owner.spec().dialect(), &label.schema, &label.name)
}
fn boolean(value: bool) -> String {
    t!("view.jobs.continuous_aggregates.boolean", value = value.to_string())
}
