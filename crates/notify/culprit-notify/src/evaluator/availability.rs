//! A degradation wins over recovery at an ambiguous instant.
use super::{AlertEvaluator, availability_dedup_key, availability_event, parse_utc, timestamp};
use crate::{
    AvailabilityAlertInput, SanitizedAlertEvent,
    store::{DeduplicationState, TrackedAvailability},
};
use chrono::{DateTime, Utc};
use culprit_model::Result;

struct Observation<'a> {
    item: &'a AvailabilityAlertInput,
    instant: DateTime<Utc>,
    degraded: bool,
}

impl<'a> Observation<'a> {
    fn read(item: &'a AvailabilityAlertInput) -> Result<Self> {
        let instant = parse_utc(&item.observed_at)?;
        let degraded = item.state != "observed" || !item.input_read_complete || !item.context_issues.is_empty();
        Ok(Self { item, instant, degraded })
    }

    fn advances(&self, tracked: &TrackedAvailability) -> Result<bool> {
        let previous = parse_utc(&tracked.updated_at)?;
        // Lower severity can only clear a degradation at a strictly later instant.
        Ok((self.instant, self.degraded, &self.item.state) > (previous, tracked.degraded, &tracked.last_state))
    }

    fn tracked(&self, delivered: bool) -> TrackedAvailability {
        TrackedAvailability {
            delivered,
            degraded: self.degraded,
            last_state: self.item.state.clone(),
            updated_at: timestamp(self.instant),
            resource_alias: self.item.connection_alias.clone(),
            database_name: self.item.database_name.clone(),
            environment: self.item.environment.clone(),
        }
    }
}

impl AlertEvaluator {
    pub(super) fn evaluate_availability(
        &self,
        availability: &[AvailabilityAlertInput],
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let mut observations = availability.iter().map(Observation::read).collect::<Result<Vec<_>>>()?;
        // Evaluate the winning state first on a tie so a contradictory copy cannot emit a transient recovery.
        observations.sort_by(|left, right| {
            left.instant
                .cmp(&right.instant)
                .then_with(|| left.item.resource_id.cmp(&right.item.resource_id))
                .then_with(|| right.degraded.cmp(&left.degraded))
                .then_with(|| right.item.state.cmp(&left.item.state))
                .then_with(|| left.item.connection_alias.cmp(&right.item.connection_alias))
                .then_with(|| left.item.database_name.cmp(&right.item.database_name))
                .then_with(|| left.item.environment.cmp(&right.item.environment))
        });
        for observation in observations {
            let item = observation.item;
            let previous = state.availability.get(&item.resource_id);
            if let Some(tracked) = previous
                && !observation.advances(tracked)?
            {
                continue;
            }
            let changed = previous.is_some_and(|tracked| tracked.degraded) != observation.degraded;
            let tracked = observation.tracked(!changed && previous.is_some_and(|tracked| tracked.delivered));
            if changed {
                emitted.push(availability_event(
                    self,
                    item,
                    availability_dedup_key(&item.resource_id),
                    observation.degraded,
                    &tracked.updated_at,
                ));
            }
            state.availability.insert(item.resource_id.clone(), tracked);
        }
        Ok(())
    }
}
