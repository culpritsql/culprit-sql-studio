//! Evaluate windows in observation order. A complete assessment remains a watermark even after the last resolution.
use super::{AlertBatchInput, AlertEvaluator, finding_dedup_key, parse_utc, timestamp};
use crate::{
    AlertCategory, AlertSeverity, AlertTransition, FindingAlertInput, SanitizedAlertEvent,
    event::{AlertFacts, AlertedStatement, CaseStatement},
    store::{DeduplicationState, TrackedFinding},
};
use chrono::{DateTime, Utc};
use culprit_model::{Error, Result, Severity, finding::Actionability, t};
use serde::de::{DeserializeOwned, value::StrDeserializer};
use std::collections::{BTreeMap, BTreeSet};

fn model_value<T: DeserializeOwned>(wire: &str) -> Result<T> {
    T::deserialize(StrDeserializer::<serde::de::value::Error>::new(wire))
        .map_err(|_| Error::invalid(t!("notify.config.invalid_finding")))
}

struct Window<'a> {
    finding: &'a FindingAlertInput,
    until: DateTime<Utc>,
    active: bool,
}

impl<'a> Window<'a> {
    fn read(finding: &'a FindingAlertInput) -> Result<Self> {
        let severity: Severity = model_value(&finding.severity)?;
        let action: Actionability = model_value(&finding.actionability)?;
        let until = parse_utc(&finding.observed_until)?;
        if parse_utc(&finding.observed_from)? > until {
            return Err(Error::invalid(t!("notify.config.invalid_timestamp")));
        }
        let active = !finding.inactive && severity == Severity::High && action.is_actionable();
        Ok(Self { finding, until, active })
    }

    fn key(&self) -> (&'a str, &'a str) {
        (&self.finding.resource_id, &self.finding.finding_id)
    }

    fn tracking(&self, count: u32, minimum: u32) -> TrackedFinding {
        let finding = self.finding;
        TrackedFinding {
            delivered: false,
            consecutive_windows: count,
            last_window_until: timestamp(self.until),
            alerted: count >= minimum,
            engine: finding.engine.clone(),
            resource_alias: finding.connection_alias.clone(),
            database_name: finding.database_name.clone(),
            environment: finding.environment.clone(),
            headline: finding.title.clone(),
        }
    }
}

enum FindingChange<'a> {
    Triggered { statement: Option<&'a CaseStatement> },
    Resolved { at: &'a str },
}

impl TrackedFinding {
    /// A recovery describes the same opening, including when a later capture used a different label.
    fn event<'a>(&'a self, (resource, id): (&str, &str), change: FindingChange<'a>) -> AlertFacts<'a> {
        let (transition, severity, observed_at, statement) = match change {
            FindingChange::Triggered { statement } => {
                (AlertTransition::Triggered, AlertSeverity::High, self.last_window_until.as_str(), statement)
            }
            FindingChange::Resolved { at } => (AlertTransition::Resolved, AlertSeverity::Info, at, None),
        };
        AlertFacts {
            dedup_key: finding_dedup_key(resource, id),
            category: AlertCategory::HighFinding,
            transition,
            severity,
            engine: Some(&self.engine),
            resource: &self.resource_alias,
            database: self.database_name.as_deref(),
            environment: self.environment.as_deref(),
            observed_at,
            statement: statement.cloned().map(AlertedStatement::Case),
            course: None,
            availability: None,
        }
    }
}

/// Only a missing finding inherits the resource's assessment time. An explicit observation
/// must keep its own clock even when the batch includes newer findings for the same resource.
#[derive(Default)]
struct Assessment<'a> {
    latest: BTreeMap<&'a str, DateTime<Utc>>,
    observed: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> Assessment<'a> {
    fn record(&mut self, window: &Window<'a>) {
        self.latest.insert(window.key().0, window.until);
        self.observed.insert(window.key());
    }

    fn resolve_absent(
        &self,
        evaluator: &AlertEvaluator,
        resource: &str,
        evaluated_at: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        // An explicitly older capture cannot claim freshness merely because it was replayed now.
        let until = self.latest.get(resource).copied().unwrap_or(evaluated_at);
        if state.assessed_until.get(resource).is_some_and(|prior| *prior >= until) {
            return Ok(());
        }
        state.assessed_until.insert(resource.to_owned(), until);
        let Some(records) = state.findings.get(resource) else { return Ok(()) };
        let absent: Vec<_> =
            records.keys().filter(|id| !self.observed.contains(&(resource, id.as_str()))).cloned().collect();
        for id in absent {
            evaluator.close_finding((resource, &id), until, state, emitted)?;
        }
        Ok(())
    }
}

impl AlertEvaluator {
    pub(super) fn evaluate_findings(
        &self,
        batch: &AlertBatchInput,
        now: DateTime<Utc>,
        horizon_cutoff: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let mut windows = batch.findings.iter().map(Window::read).collect::<Result<Vec<_>>>()?;
        // Decide ties before changing a streak. A contradictory copy cannot resolve and reopen an alert.
        windows.sort_by_key(|window| {
            let item = window.finding;
            (
                window.until,
                window.key(),
                !window.active,
                &item.engine,
                &item.connection_alias,
                &item.database_name,
                &item.environment,
                &item.title,
                &item.statement,
            )
        });
        windows.dedup_by(|a, b| a.until == b.until && a.key() == b.key());
        let mut assessment = Assessment::default();
        for window in windows {
            let resource = window.key().0;
            let complete = batch.assessed_finding_resources.contains(resource);
            if complete {
                assessment.record(&window);
            }
            if state.assessed_until.get(resource).is_some_and(|last| *last > window.until) {
                continue;
            }
            if window.active && window.until >= horizon_cutoff {
                self.observe_finding(&window, state, emitted)?;
            } else if complete && !window.active {
                self.close_finding(window.key(), window.until, state, emitted)?;
            }
        }
        for resource in &batch.assessed_finding_resources {
            assessment.resolve_absent(self, resource, now, state, emitted)?;
        }
        Ok(())
    }

    fn close_finding(
        &self,
        (resource, id): (&str, &str),
        until: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let Some(records) = state.findings.get_mut(resource) else { return Ok(()) };
        let Some(tracked) = records.get(id) else { return Ok(()) };
        if parse_utc(&tracked.last_window_until)? >= until {
            return Ok(());
        }
        if tracked.alerted {
            self.disclosure.require_saved_engine(&tracked.engine)?;
            let at = timestamp(until);
            emitted.push(self.publish(tracked.event((resource, id), FindingChange::Resolved { at: &at })));
        }
        records.remove(id);
        if records.is_empty() {
            state.findings.remove(resource);
        }
        Ok(())
    }

    fn observe_finding(
        &self,
        window: &Window<'_>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let finding = window.finding;
        let records = state.findings.entry(finding.resource_id.clone()).or_default();
        let mut count = 1;
        if let Some(tracked) = records.get_mut(&finding.finding_id) {
            if parse_utc(&tracked.last_window_until)? >= window.until {
                return Ok(());
            }
            count = tracked.consecutive_windows.saturating_add(1);
            if tracked.alerted {
                // Advance the clock without changing the observation that the receiver saw.
                tracked.consecutive_windows = count;
                tracked.last_window_until = timestamp(window.until);
                return Ok(());
            }
        }
        let tracked = window.tracking(count, self.policy.min_consecutive_windows);
        if tracked.alerted {
            let opening = FindingChange::Triggered { statement: finding.statement.as_ref() };
            emitted.push(self.publish(tracked.event(window.key(), opening)));
        }
        records.insert(finding.finding_id.clone(), tracked);
        Ok(())
    }
}
