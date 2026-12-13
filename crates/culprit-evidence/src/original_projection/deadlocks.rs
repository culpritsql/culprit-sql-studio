//! A retained graph is an observed event. Counts require both guaranteed native retention and a complete archive read.
use super::invalid;
use culprit_model::{
    MeasurementScope, ResolvedEngine, Result,
    deadlock::{Deadlock, DeadlockReport},
    locate_error,
};
use culprit_protocol::{CollectionTarget, DeadlockEvent, EventHistoryDescription};
use std::collections::HashSet;
use std::time::Duration;

pub struct History<'a> {
    source: &'a str,
    scope: MeasurementScope,
    description: &'a EventHistoryDescription,
    duration: Duration,
    owner: ResolvedEngine,
}

impl<'a> History<'a> {
    pub fn bind(
        source: &'a str,
        target: &CollectionTarget,
        description: &'a EventHistoryDescription,
        owner: ResolvedEngine,
    ) -> Result<Self> {
        if owner.id() != target.engine() {
            return Err(locate_error!(invalid()));
        }
        let duration = description.duration().ok_or_else(|| locate_error!(invalid()))?;
        Ok(Self { source, scope: target.measurement_scope(), description, duration, owner })
    }

    pub fn graph(&self, event: &DeadlockEvent) -> Result<Deadlock> {
        if self.description.unavailable_error.is_some() || !self.description.accepts(&event.at) {
            return Err(locate_error!(invalid()));
        }
        event.graph(self.source, self.scope, self.owner)
    }

    pub fn report<'e>(
        &self,
        events: impl Iterator<Item = Result<&'e DeadlockEvent>>,
        read_complete: bool,
        evidence: &mut super::finding::OperationalEvidence,
    ) -> Result<Option<DeadlockReport>> {
        let mut deadlocks = Vec::new();
        let mut seen = HashSet::new();
        for row in events {
            let event = row?;
            if !seen.insert((&event.position, event.graph_ordinal)) {
                return Err(locate_error!(invalid()));
            }
            deadlocks.push(self.graph(event)?);
        }
        if self.description.unavailable_error.is_some() {
            return Ok(None);
        }
        // Bind before report ordering. A receipt must identify the original event, even on ties.
        for (position, graph) in deadlocks.iter().enumerate() {
            evidence.record_graph(graph.group(), position);
        }
        // Export timestamps use fixed-width UTC. Preserve native order across simultaneous graphs.
        deadlocks.sort_by(|a, b| b.at.cmp(&a.at));
        Ok(Some(DeadlockReport {
            scope: Some(self.scope),
            deadlocks,
            source: self.source.to_owned(),
            since_hours: self.duration.as_secs_f64() / 3600.0,
            recent_only: !self.description.history_complete || !read_complete,
            ..Default::default()
        }))
    }
}
