//! Render the retained continuous aggregate and its observed materialization state.
use super::evidence::{TimescaleContinuousAggregate, TimescaleRelationLabel};
use culprit_model::{Metric, SectionEntry, dialect::Dialect, key, message, t};

impl TimescaleContinuousAggregate {
    pub(super) fn section_entry(&self, dialect: &dyn Dialect) -> (SectionEntry, Vec<Metric>) {
        let mut metrics = vec![
            Metric::said_text(key!("view.jobs.metric.observed_at"), &self.observed_at),
            Metric::said_text(key!("view.jobs.metric.owner"), &self.owner),
            Metric::said_text(
                key!("view.jobs.continuous_aggregates.source"),
                relation(dialect, &self.source_hypertable),
            ),
            Metric::said_text(
                key!("view.jobs.continuous_aggregates.materialization"),
                relation(dialect, &self.materialization_hypertable),
            ),
            Metric::said_text(
                key!("view.jobs.continuous_aggregates.query_mode"),
                t!("view.jobs.continuous_aggregates.mode", materialized = self.materialized_only.to_string()),
            ),
            Metric::said_text(key!("view.jobs.continuous_aggregates.compression"), boolean(self.compression_enabled)),
        ];
        if let Some(granular) = self.granular_refresh_enabled {
            metrics.push(Metric::said_text(key!("view.jobs.continuous_aggregates.granular"), boolean(granular)));
        }
        if let Some(materialization) = &self.materialization {
            metrics
                .push(Metric::said_text(key!("view.jobs.continuous_aggregates.boundary"), &materialization.boundary));
            if let Some(freshness) = self.freshness_description() {
                metrics.push(Metric::said_text(key!("view.jobs.continuous_aggregates.objective"), freshness.render()));
            }
            if let Some(range) = &materialization.pending {
                metrics.push(Metric::said_text(
                    key!("view.jobs.continuous_aggregates.pending"),
                    t!("view.jobs.continuous_aggregates.range", from = &range.from, through = &range.through),
                ));
            }
        }
        let section = SectionEntry {
            title: message!("view.jobs.continuous_aggregates.title", name = relation(dialect, &self.view)).into(),
            explanation: match &self.materialization {
                Some(state) if state.pending.is_some() => {
                    message!("view.jobs.continuous_aggregates.changed_range")
                }
                Some(_) => message!("view.jobs.continuous_aggregates.recorded_boundary"),
                None => message!("view.jobs.continuous_aggregates.explanation"),
            }
            .into(),
            investigation: vec![message!("view.jobs.continuous_aggregates.investigate").into()],
            verification: vec![message!("view.jobs.continuous_aggregates.verify").into()],
            values: Vec::new(),
        };
        (section, metrics)
    }
}

fn relation(dialect: &dyn Dialect, label: &TimescaleRelationLabel) -> String {
    dialect.qualified(&[&label.schema, &label.name]).unwrap_or_else(|_| "…".to_owned())
}
fn boolean(value: bool) -> String {
    t!("view.jobs.continuous_aggregates.boolean", value = value.to_string())
}
