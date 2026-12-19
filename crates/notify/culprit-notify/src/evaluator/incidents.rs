use super::{AlertEvaluator, IncidentAlertInput, parse_utc, timestamp};
use crate::{
    AlertCategory, AlertSeverity, AlertTransition, SanitizedAlertEvent,
    event::AlertFacts,
    store::{DeduplicationState, EpisodeAlertStatus, TrackedEpisode},
};
use chrono::{DateTime, Utc};
use culprit_model::Result;

struct Observation<'a> {
    incident: &'a IncidentAlertInput,
    first: DateTime<Utc>,
    until: Option<DateTime<Utc>>,
    resolved: bool,
}

impl<'a> Observation<'a> {
    fn read(incident: &'a IncidentAlertInput) -> Option<Result<Self>> {
        let resolved = match incident.lifecycle.as_str() {
            "active" => false,
            "resolved" => true,
            _ => return None,
        };
        let until = parse_utc(&incident.observed_until).ok();
        Some(parse_utc(&incident.first_recorded_observation).map(|first| Self { incident, first, until, resolved }))
    }

    fn instant(&self) -> DateTime<Utc> {
        self.until.unwrap_or(self.first)
    }

    fn advance(&self, horizon: DateTime<Utc>, state: &mut DeduplicationState) -> Result<Option<AlertTransition>> {
        use EpisodeAlertStatus::{Resolved, SuppressedBackfill, Triggered};
        let key = self.incident.canonical_storage_key();
        let previous = state.episodes.get(&key);
        if let Some(record) = previous {
            let last = record.retention_time()?;
            if self.instant() < last || (self.instant() == last && record.status == Resolved) {
                return Ok(None);
            }
        }
        let prior = previous.map(|record| &record.status);
        let (status, transition) = match (self.resolved, prior) {
            (true, Some(Triggered)) => (Resolved, Some(AlertTransition::Resolved)),
            (true, _) => (Resolved, None),
            // Enrichment of an existing episode can never trigger a second page.
            (false, Some(Triggered)) => (Triggered, None),
            (false, Some(SuppressedBackfill)) => (SuppressedBackfill, None),
            (false, _) if self.first < horizon => (SuppressedBackfill, None),
            (false, _) => (Triggered, Some(AlertTransition::Triggered)),
        };
        let record = TrackedEpisode {
            delivered: status == Triggered && previous.is_some_and(|record| record.delivered),
            status,
            first_observed_at: timestamp(self.first),
            updated_at: self.until.map(timestamp).unwrap_or_else(|| self.incident.observed_until.clone()),
            resource_alias: self.incident.connection_alias.clone(),
            database_name: self.incident.database_name.clone(),
            environment: self.incident.environment.clone(),
            headline: self.incident.title.clone(),
        };
        state.episodes.insert(key, record);
        Ok(transition)
    }
}

impl AlertEvaluator {
    pub(super) fn evaluate_incidents(
        &self,
        incidents: &[IncidentAlertInput],
        horizon_cutoff: DateTime<Utc>,
        evaluated_at: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let mut observations = incidents.iter().filter_map(Observation::read).collect::<Result<Vec<_>>>()?;
        // An explicit lifecycle resolution closes an opening even at the same recorded precision.
        observations.sort_by_key(|row| (row.instant(), row.resolved));
        for row in observations {
            let Some(transition) = row.advance(horizon_cutoff, state)? else { continue };
            let incident = row.incident;
            emitted.push(self.publish(AlertFacts {
                dedup_key: incident.dedup_key(),
                category: AlertCategory::Incident,
                transition,
                severity: if row.resolved { AlertSeverity::Info } else { AlertSeverity::Critical },
                engine: incident.engine.as_ref(),
                has_database: incident.database_name.is_some(),
                environment: incident.environment.as_deref(),
                culprit_query: incident.culprit_query.as_deref(),
                observed_at: &timestamp(row.until.unwrap_or(evaluated_at)),
            }));
        }
        Ok(())
    }
}
