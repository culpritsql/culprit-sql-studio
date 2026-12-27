//! Bind the event owner's native read to the host's authenticated observations.
use culprit_core::Observation;
use culprit_model::error::Result;
use culprit_mysql_knowledge::{
    facts::MysqlFact,
    jobs::{self, EventAcquisition},
};
use culprit_protocol::{CollectionBudget, CollectionStop};

pub(crate) type MysqlEventsSnapshot = jobs::MysqlEventsSnapshot<Observation>;

/// Attach the native event row to the host observation tag shared by collection and scan publication.
pub(crate) fn bind_event_acquisition(read: EventAcquisition) -> Result<MysqlEventsSnapshot> {
    // The host row keeps the event's clock. The native sample clock must agree before it is consumed.
    if !read.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    let EventAcquisition { context, metadata, sources, observations } = read;
    let observations = observations
        .into_iter()
        .map(|sample| {
            let fact = MysqlFact::MysqlScheduledEvent(Box::new(sample.row));
            Observation::engine_sample(sample.source.as_str(), sample.key, fact.into())
        })
        .collect();
    Ok(MysqlEventsSnapshot { context, metadata, sources, observations })
}

/// Budget the published envelope rather than charging the native reader for unrelated transient fields.
pub(crate) fn check_event_wire_size(read: &EventAcquisition, budget: &CollectionBudget) -> Result<()> {
    bind_event_acquisition(read.clone())?.check_complete_wire(budget)
}

#[cfg(test)]
mod tests;
