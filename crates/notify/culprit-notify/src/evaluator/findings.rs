//! Evaluate windows in observation order. A complete assessment remains a watermark even after the last resolution.
use super::{AlertBatchInput, AlertEvaluator, finding_dedup_key, finding_resolution, parse_utc, timestamp};
use crate::{
    AlertCategory, AlertSeverity, AlertTransition, FindingAlertInput, SanitizedAlertEvent,
    event::AlertFacts,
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
}

/// A later assessment can close an opening. At the same instant positive evidence wins over absence.
#[derive(Default)]
struct Assessment<'a> {
    latest: BTreeMap<&'a str, DateTime<Utc>>,
    active: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> Assessment<'a> {
    fn record(&mut self, window: &Window<'a>) {
        self.latest.insert(window.key().0, window.until);
        if window.active {
            self.active.insert(window.key());
        } else {
            self.active.remove(&window.key());
        }
    }

    fn resolve(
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
        let Some(records) = state.findings.get_mut(resource) else { return Ok(()) };
        let mut closed = Vec::new();
        for (id, tracked) in records.iter() {
            if self.active.contains(&(resource, id.as_str()))
                || tracked.retention_time()?.is_some_and(|last| last >= until)
            {
                continue;
            }
            if tracked.alerted {
                emitted.push(finding_resolution(evaluator, resource, id, tracked, &timestamp(until)));
            }
            closed.push(id.clone());
        }
        for id in closed {
            records.remove(&id);
        }
        if records.is_empty() {
            state.findings.remove(resource);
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
        // Process a same-time active row last, so an inactive copy cannot erase it.
        windows.sort_by_key(|window| (window.until, window.active));
        let mut assessment = Assessment::default();
        for window in windows {
            assessment.record(&window);
            if window.active && window.until >= horizon_cutoff {
                self.observe_finding(&window, state, emitted)?;
            }
        }
        for resource in &batch.assessed_finding_resources {
            assessment.resolve(self, resource, now, state, emitted)?;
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
        if state.assessed_until.get(&finding.resource_id).is_some_and(|last| *last > window.until) {
            return Ok(());
        }
        let records = state.findings.entry(finding.resource_id.clone()).or_default();
        let entry = records.entry(finding.finding_id.clone()).or_insert_with(|| TrackedFinding {
            delivered: false,
            consecutive_windows: 0,
            last_window_until: String::new(),
            alerted: false,
            engine: finding.engine.clone(),
            resource_alias: finding.connection_alias.clone(),
            database_name: finding.database_name.clone(),
            environment: finding.environment.clone(),
            headline: finding.title.clone(),
        });
        if entry.retention_time()?.is_some_and(|last| last >= window.until) {
            return Ok(());
        }
        entry.consecutive_windows = entry.consecutive_windows.saturating_add(1);
        entry.last_window_until = timestamp(window.until);
        entry.engine = finding.engine.clone();
        entry.headline = finding.title.clone();
        if !entry.alerted && entry.consecutive_windows >= self.policy.min_consecutive_windows {
            entry.alerted = true;
            emitted.push(self.publish(AlertFacts {
                dedup_key: finding_dedup_key(&finding.resource_id, &finding.finding_id),
                category: AlertCategory::HighFinding,
                transition: AlertTransition::Triggered,
                severity: AlertSeverity::High,
                engine: finding.engine.as_ref(),
                has_database: finding.database_name.is_some(),
                environment: finding.environment.as_deref(),
                culprit_query: finding.query_sql.as_deref(),
                observed_at: &entry.last_window_until,
            }));
        }
        Ok(())
    }
}
