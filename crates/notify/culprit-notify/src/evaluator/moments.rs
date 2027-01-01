//! Troubles that were over at once, such as a deadlock or a failed job. Nothing goes on, so such an incident gets one
//! message and no all-clear. The same trouble can come back every minute, and then most of its times stay quiet.
use super::{AlertEvaluator, IncidentAlertInput, parse_utc, timestamp};
use crate::{
    AlertCategory, AlertSeverity, AlertTransition, SanitizedAlertEvent, deterministic_dedup_key,
    event::{AlertFacts, AlertedStatement, IncidentCourse},
    store::{DeduplicationState, SeenMoments, ToldTrouble},
};
use chrono::{DateTime, Duration, Utc};
use culprit_model::{
    Result,
    moment::{Happened, MomentTrouble, NEWS_HOURS},
};
use std::collections::BTreeMap;

/// So long after a message about a trouble the next one waits. It counts from the message and not from the last time, or
/// else a job that fails every night would be told only once.
pub(crate) const QUIET_HOURS: i64 = 48;

/// The newest incident of a trouble that happened again.
struct Newest<'a> {
    incident: &'a IncidentAlertInput,
    happened: &'a Happened,
    until: DateTime<Utc>,
}

impl IncidentAlertInput {
    pub(super) fn is_moment(&self) -> bool {
        self.lifecycle == "happened"
    }
}

/// Whoever wants to hear of deadlocks alone can pick them out.
fn category(trouble: &MomentTrouble) -> AlertCategory {
    if trouble.is_deadlock { AlertCategory::Deadlock } else { AlertCategory::Incident }
}

impl AlertEvaluator {
    pub(super) fn evaluate_moments(
        &self,
        incidents: &[IncidentAlertInput],
        now: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let news = self.policy.novelty_horizon()?.max(Duration::hours(NEWS_HOURS.into()));
        // Nobody knows any more which times of an older one were counted, so it counts for nothing.
        let is_forgotten = |until: DateTime<Utc>| now - until > news + Duration::hours(QUIET_HOURS);
        state.moments.retain(|_, seen| parse_utc(&seen.until).is_ok_and(|until| !is_forgotten(until)));
        let mut again = BTreeMap::<String, Newest<'_>>::new();
        // A row that a collector wrote before it named the trouble says neither what it's about nor how often it happened.
        let of_moments = incidents.iter().filter(|incident| incident.is_moment());
        for (incident, happened) in of_moments.filter_map(|incident| Some((incident, incident.happened.as_ref()?))) {
            let until = parse_utc(&incident.observed_until)?;
            if is_forgotten(until) {
                continue;
            }
            let seen =
                state.moments.entry(incident.canonical_storage_key()).or_insert_with(|| SeenMoments::none(until));
            let Some(more) = happened.times.checked_sub(seen.times).filter(|more| *more > 0) else { continue };
            *seen = SeenMoments { times: happened.times, until: timestamp(until) };
            let Happened { trouble, .. } = happened;
            let trouble = deterministic_dedup_key(category(trouble), &["trouble", &trouble.key]);
            state.troubles.entry(trouble.clone()).or_insert_with(|| ToldTrouble::never(until)).happened(more, until)?;
            let newest = again.entry(trouble).or_insert(Newest { incident, happened, until });
            if newest.until < until {
                *newest = Newest { incident, happened, until };
            }
        }
        let mut again: Vec<_> = again.into_iter().collect();
        again.sort_by_key(|(_, newest)| newest.until);
        for (dedup_key, Newest { incident, happened, until }) in again {
            let Some(known) = state.troubles.get_mut(&dedup_key) else { continue };
            let last_message = known.told_at.as_deref().map(parse_utc).transpose()?;
            let is_quiet = last_message.is_some_and(|told| now - told < Duration::hours(QUIET_HOURS));
            if is_quiet || now - until > news {
                continue;
            }
            let course = IncidentCourse::Happened {
                times: std::mem::take(&mut known.since),
                again: known.told_at.replace(timestamp(now)).is_some(),
                last: happened.last.clone(),
            };
            emitted.push(self.publish(AlertFacts {
                dedup_key,
                category: category(&happened.trouble),
                transition: AlertTransition::Happened,
                severity: AlertSeverity::Critical,
                engine: Some(&incident.engine),
                resource: &incident.connection_alias,
                database: incident.database_name.as_deref(),
                environment: incident.environment.as_deref(),
                statement: incident.statement.clone().map(AlertedStatement::Case),
                observed_at: &timestamp(until),
                course: Some(course),
                availability: None,
            }));
        }
        Ok(())
    }
}
