use super::{AlertEvaluator, IncidentAlertInput, parse_utc, timestamp};
use crate::{
    AlertCategory, AlertSeverity, AlertTransition, SanitizedAlertEvent,
    event::{AlertFacts, AlertedStatement, IncidentCourse},
    store::{DeduplicationState, EpisodeAlertStatus, TrackedEpisode},
};
use chrono::{DateTime, Utc};
use culprit_model::Result;
use std::collections::BTreeSet;

struct Observation<'a> {
    incident: &'a IncidentAlertInput,
    first: DateTime<Utc>,
    until: DateTime<Utc>,
    resolved: bool,
}

impl<'a> Observation<'a> {
    fn read(incident: &'a IncidentAlertInput) -> Result<Option<Self>> {
        let resolved = match incident.lifecycle.as_str() {
            "active" => false,
            "resolved" => true,
            _ => return Ok(None),
        };
        let first = parse_utc(&incident.first_recorded_observation)?;
        let until = parse_utc(&incident.observed_until)?;
        Ok(Some(Self { incident, first, until, resolved }))
    }

    fn advance(&self, horizon: DateTime<Utc>, state: &mut DeduplicationState) -> Result<Option<AlertTransition>> {
        use EpisodeAlertStatus::{Resolved, SuppressedBackfill, Triggered};
        let key = self.incident.canonical_storage_key();
        let previous = state.episodes.get(&key);
        if let Some(record) = previous {
            let last = parse_utc(&record.updated_at)?;
            if self.until < last || (self.until == last && record.status == Resolved) {
                return Ok(None);
            }
        }
        let prior = previous.map(|record| &record.status);
        let (status, transition) = match (self.resolved, prior) {
            (true, Some(Triggered)) if self.incident.goes_on_in.is_some() => (Resolved, Some(AlertTransition::GoesOn)),
            (true, Some(Triggered)) => (Resolved, Some(AlertTransition::Resolved)),
            (true, _) => (Resolved, None),
            // Enrichment of an existing episode can never trigger a second page.
            (false, Some(Triggered)) => (Triggered, None),
            (false, Some(SuppressedBackfill)) => (SuppressedBackfill, None),
            // An incident that was over can come back. When it began long ago doesn't matter then.
            (false, Some(Resolved)) if self.until >= horizon => (Triggered, Some(AlertTransition::Triggered)),
            (false, _) if self.first < horizon => (SuppressedBackfill, None),
            (false, _) => (Triggered, Some(AlertTransition::Triggered)),
        };
        let goes_on_in = match transition {
            Some(AlertTransition::GoesOn) => self.incident.goes_on_in.clone(),
            _ if self.resolved => previous.and_then(|record| record.goes_on_in.clone()),
            _ => None,
        };
        let record = TrackedEpisode {
            delivered: status == Triggered && previous.is_some_and(|record| record.delivered),
            status,
            first_observed_at: timestamp(self.first),
            updated_at: timestamp(self.until),
            resource_alias: self.incident.connection_alias.clone(),
            database_name: self.incident.database_name.clone(),
            environment: self.incident.environment.clone(),
            headline: self.incident.title.clone(),
            goes_on_in,
        };
        state.episodes.insert(key, record);
        Ok(transition)
    }

    fn course(&self, transition: AlertTransition, state: &DeduplicationState) -> Option<IncidentCourse> {
        match transition {
            AlertTransition::GoesOn => Some(IncidentCourse::GoesOn { at: self.incident.goes_on_at.clone() }),
            AlertTransition::Triggered => {
                let ended_here = state
                    .episodes
                    .values()
                    .filter(|other| other.goes_on_in.as_ref() == Some(&self.incident.episode_id));
                let from: BTreeSet<_> = ended_here.map(|other| other.resource_alias.clone()).collect();
                IncidentCourse::takes_over(from.into_iter().collect())
            }
            _ => None,
        }
    }
}

impl AlertEvaluator {
    pub(super) fn evaluate_incidents(
        &self,
        incidents: &[IncidentAlertInput],
        horizon_cutoff: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let mut observations =
            incidents.iter().filter_map(|row| Observation::read(row).transpose()).collect::<Result<Vec<_>>>()?;
        // An explicit lifecycle resolution closes an opening even at the same recorded precision.
        // One that goes on in another one comes first. So it brings no alert if none is out yet, and the other one knows
        // from whose alert it takes over.
        observations.sort_by_key(|row| (row.incident.goes_on_in.is_none(), row.until, row.resolved));
        for row in observations {
            let Some(transition) = row.advance(horizon_cutoff, state)? else { continue };
            let incident = row.incident;
            emitted.push(self.publish(AlertFacts {
                dedup_key: incident.dedup_key(),
                category: AlertCategory::Incident,
                transition,
                severity: if row.resolved { AlertSeverity::Info } else { AlertSeverity::Critical },
                engine: Some(&incident.engine),
                resource: &incident.connection_alias,
                database: incident.database_name.as_deref(),
                environment: incident.environment.as_deref(),
                statement: incident.statement.clone().map(AlertedStatement::Case),
                observed_at: &timestamp(row.until),
                course: row.course(transition, state),
                availability: None,
            }));
        }
        Ok(())
    }
}
