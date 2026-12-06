//! Bind the event owner's native read to the host's authenticated observations.
use super::{
    CollectionBudget, CollectionDescription, NativeReadContext, Observation, ObservationBody, Result, SnapshotDataset,
    SourceContinuity, SourceObservation, StateSnapshotDescription, StateSourceCoverage, invalid,
};
use culprit_mysql_knowledge::{
    jobs::{self, ScheduledEventRecord, ScheduledEvents},
    reads::DeclaredRead,
};

pub use jobs::{
    EventAcquisition, MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType,
    MysqlEventsMetadata, MysqlScheduledEvent, SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE,
};
pub type MysqlEventsSnapshot = jobs::MysqlEventsSnapshot<crate::Observation>;
pub const MAX_MYSQL_SCHEDULED_EVENTS: usize = jobs::MAX_EVENTS as usize;

pub fn declared_event_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&(ScheduledEvents::READ.budget)())
}

fn context(
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
    metadata: &MysqlEventsMetadata,
) -> NativeReadContext {
    NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(metadata.database_writable),
    }
}

pub(crate) fn event_metadata_matches_snapshot(
    metadata: &MysqlEventsMetadata,
    snapshot: &StateSnapshotDescription,
) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Jobs
        && metadata.matches_population(
            &snapshot.observed_from,
            &snapshot.observed_until,
            snapshot.records,
            &snapshot.sources,
        )
}
pub fn event_metadata_matches_source(
    metadata: &MysqlEventsMetadata,
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
) -> bool {
    event_metadata_matches_snapshot(metadata, snapshot)
        && source.source == MYSQL_SCHEDULED_EVENTS_SOURCE
        && source.continuity == SourceContinuity::Unverified
        && metadata.matches_context(&context(source, snapshot, metadata))
}

fn event_scope(source: &CollectionDescription) -> Option<(&StateSnapshotDescription, &MysqlEventsMetadata)> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::MysqlEventsScope { metadata })),
    } = &source.observation
    else {
        return None;
    };
    Some((snapshot, metadata))
}

pub fn event_fits_source(event: &MysqlScheduledEvent, source: &CollectionDescription) -> bool {
    event_scope(source).is_some_and(|(snapshot, metadata)| {
        event_metadata_matches_source(metadata, source, snapshot)
            && metadata.admits_event(&context(source, snapshot, metadata), event)
    })
}

pub fn reopen_mysql_events(
    source: &CollectionDescription,
    observations: Vec<crate::Observation>,
) -> Result<MysqlEventsSnapshot> {
    let (snapshot, metadata) = event_scope(source).ok_or_else(|| crate::locate_error!(invalid()))?;
    if !event_metadata_matches_source(metadata, source, snapshot) {
        return Err(crate::locate_error!(invalid()));
    }
    let read = MysqlEventsSnapshot {
        context: source.snapshot_read_context()?,
        metadata: metadata.clone(),
        sources: snapshot.sources.clone(),
        observations,
    };
    read.is_valid_read(false).then_some(read).ok_or_else(|| crate::locate_error!(invalid()))
}

/// Attach the native event row to the host observation tag shared by collection and scan publication.
pub fn bind_event_acquisition(read: EventAcquisition) -> MysqlEventsSnapshot {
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
    MysqlEventsSnapshot { context, metadata, sources, observations }
}

/// Budget the published envelope rather than charging the native reader for unrelated transient fields.
pub fn check_mysql_event_wire_size(read: &EventAcquisition, budget: &CollectionBudget) -> Result<()> {
    let value = bind_event_acquisition(read.clone());
    if !value.is_valid_read(true) {
        return Err(invalid());
    }
    let bytes = serde_json::to_vec(&value).map_err(|_| invalid())?;
    if bytes.len() > budget.total_bytes as usize {
        return Err(CollectionStop::ByteLimit.error());
    }
    Ok(())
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
