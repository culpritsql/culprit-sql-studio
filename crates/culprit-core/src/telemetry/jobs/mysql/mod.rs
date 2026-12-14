//! Bind the event owner's native read to the host's authenticated observations.
use super::invalid;
use culprit_model::error::Result;
use culprit_mysql_knowledge::jobs::{self, EventAcquisition, MysqlScheduledEvent, ScheduledEventRecord};
use culprit_protocol::CollectionBudget;

pub type MysqlEventsSnapshot = jobs::MysqlEventsSnapshot<crate::Observation>;
pub const MAX_MYSQL_SCHEDULED_EVENTS: usize = jobs::MAX_EVENTS as usize;

/// Attach the native event row to the host observation tag shared by collection and scan publication.
pub fn bind_event_acquisition(read: EventAcquisition) -> Result<MysqlEventsSnapshot> {
    // The host row keeps the event's clock. The native sample clock must agree before it is consumed.
    if !read.is_valid() {
        return Err(invalid());
    }
    let EventAcquisition { context, metadata, sources, observations } = read;
    let observations = observations
        .into_iter()
        .map(|sample| {
            crate::Observation::engine_sample(
                sample.source.as_str(),
                sample.key,
                crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlScheduledEvent(Box::new(sample.row))),
            )
        })
        .collect();
    Ok(MysqlEventsSnapshot { context, metadata, sources, observations })
}

/// Budget the published envelope rather than charging the native reader for unrelated transient fields.
pub fn check_mysql_event_wire_size(read: &EventAcquisition, budget: &CollectionBudget) -> Result<()> {
    bind_event_acquisition(read.clone())?.check_complete_wire(budget)
}

impl ScheduledEventRecord for crate::Observation {
    fn scheduled_event(&self) -> Option<(&str, &str, &MysqlScheduledEvent)> {
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            crate::facts::MysqlFact::MysqlScheduledEvent(event),
        )) = &self.body
        else {
            return None;
        };
        self.is_valid().then_some((self.source.as_str(), &self.key, event))
    }
}

#[cfg(test)]
mod tests;
