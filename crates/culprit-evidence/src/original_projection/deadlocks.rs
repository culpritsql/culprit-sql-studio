//! A retained graph is an observed event. Counts require both guaranteed native retention and a complete archive read.
use super::invalid;
use culprit_model::{
    Engine, MeasurementScope, Result, SourceId, SourceOutcome, SourceState,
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
    owner: Engine,
}

impl<'a> History<'a> {
    pub fn bind(
        source: &'a str,
        target: &CollectionTarget,
        description: &'a EventHistoryDescription,
        owner: Engine,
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

    /// A missing event body qualifies the read, independently of native retention.
    /// The report's recent_only flag also records a limited native history.
    pub fn source_outcome(report: Option<&DeadlockReport>, read_complete: bool) -> Result<SourceOutcome> {
        let state = match report {
            None => SourceState::Unavailable,
            Some(history) if history.deadlocks.is_empty() => SourceState::Empty,
            Some(_) => SourceState::Collected,
        };
        Ok(state.recorded_outcome(SourceId::parse(culprit_model::coverage::sources::DEADLOCKS)?, read_complete))
    }

    pub fn report<'e>(
        &self,
        events: impl Iterator<Item = Result<(u32, &'e DeadlockEvent)>>,
        read_complete: bool,
        evidence: &mut super::finding::OperationalEvidence,
    ) -> Result<Option<DeadlockReport>> {
        let mut delivered = Vec::new();
        let mut seen = HashSet::new();
        for (position, row) in events.enumerate() {
            let (ordinal, event) = row?;
            if !seen.insert((&event.position, event.graph_ordinal)) {
                return Err(locate_error!(invalid()));
            }
            delivered.push((ordinal, position, event));
        }
        // Transport order can differ from both native order and event time.
        // Keep the delivery position for receipt lookup, even through gaps.
        delivered.sort_unstable_by_key(|&(ordinal, ..)| ordinal);
        if delivered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(locate_error!(invalid()));
        }
        let mut deadlocks = delivered.iter().map(|&(_, _, event)| self.graph(event)).collect::<Result<Vec<_>>>()?;
        if self.description.unavailable_error.is_some() {
            return Ok(None);
        }
        for ((_, position, _), graph) in delivered.into_iter().zip(&deadlocks) {
            evidence.record_graph(graph.group(), position);
        }
        Deadlock::sort_newest_first(&mut deadlocks);
        let recent_only = !self.description.history_complete || !read_complete;
        Ok(Some(DeadlockReport {
            scope: Some(self.scope),
            deadlocks,
            source: self.source.to_owned(),
            since_hours: self.duration.as_secs_f64() / 3600.0,
            recent_only,
            note: recent_only.then(|| culprit_model::message!("evidence.deadlocks.limited_history").into()),
            ..Default::default()
        }))
    }
}
