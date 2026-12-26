//! Recorded event-catalog population and its typed live/retained read.
use super::*;
use crate::facts::rows::{OwnRow, scheduled_event};
use culprit_model::{ObservationBounds, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{CollectionDescriptionFields, NativeReadContext, Sample};
use culprit_protocol::{DatasetFields, StateSnapshotDescription, source_observation::CollectionSource};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlEventsMetadata {
    /// This is the global configured value. ON does not establish that a scheduler thread is running.
    pub scheduler_setting: Option<MysqlEventSchedulerSetting>,
    pub scheduler_observed_at: String,
    /// Direct native global/schema EVENT privileges prove visibility; role-only grants remain unknown.
    pub database_event_visibility: bool,
    pub layout: MysqlEventCatalogLayout,
    /// Retained native local fields keep the original event and catalog-session zone context; no UTC conversion.
    pub session_time_zone: Option<String>,
    pub database_writable: bool,
}
impl MysqlEventsMetadata {
    pub fn matches_population(&self, from: &str, until: &str, records: u32, sources: &[StateSourceCoverage]) -> bool {
        records <= MAX_EVENTS
            && self.session_time_zone.as_ref().is_none_or(|zone| valid_evidence_key(zone) && zone.len() <= 128)
            && ObservationBounds::new(from, until).is_some_and(|bounds| bounds.contains(&self.scheduler_observed_at))
            && matches!(sources,[coverage]
                if coverage.source == SOURCE && coverage.records == records && coverage.is_valid()
                && (!coverage.complete_scope || self.database_event_visibility && self.layout == MysqlEventCatalogLayout::Available)
                && (self.layout == MysqlEventCatalogLayout::Available
                    || coverage.records == 0 && coverage.state == SourceState::Unavailable))
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<DatasetFields<D>>) -> bool {
        matches!(snapshot.dataset, DatasetFields::Jobs)
            && snapshot.is_valid()
            && self.matches_population(
                &snapshot.observed_from,
                &snapshot.observed_until,
                snapshot.records,
                &snapshot.sources,
            )
    }

    pub fn source_context<D>(
        &self,
        source: &impl CollectionSource,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> Option<NativeReadContext> {
        if source.source_name() != SOURCE
            || *source.continuity() != SourceContinuity::Unverified
            || !self.matches_snapshot(snapshot)
        {
            return None;
        }
        let (target, partition) = source.target_partition();
        let context = snapshot.read_context(target, partition, Some(self.database_writable));
        self.matches_context(&context).then_some(context)
    }

    pub fn matches_context(&self, context: &NativeReadContext) -> bool {
        context.target.engine() == crate::ID
            && context.target.database().is_some()
            && context.has_qualified_local_owner()
            && context.database_writable == Some(self.database_writable)
            && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                if member.kind == SharedResourceKind::Instance)
    }

    pub fn admits_event(&self, context: &NativeReadContext, event: &MysqlScheduledEvent) -> bool {
        self.layout == MysqlEventCatalogLayout::Available
            && context.target.database().is_some_and(|database| event.valid_for(&database.database))
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(event.observed_at.as_str()))
    }
}

/// One read of the event catalog, before a host has made rows of its own out of it.
#[derive(Clone, Debug, PartialEq)]
pub struct EventAcquisition {
    pub context: NativeReadContext,
    pub metadata: MysqlEventsMetadata,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<Sample<MysqlScheduledEvent>>,
}

impl EventAcquisition {
    /// Whether every event was saved under its own key and clock, and the catalog names no event twice.
    pub fn is_valid(&self) -> bool {
        self.metadata.accepts(&self.context, &self.sources, self.observations.iter().map(sampled_event), true)
    }
}

fn sampled_event(sample: &Sample<MysqlScheduledEvent>) -> Option<SavedEvent<'_>> {
    let own_key = sample.row.key().ok()?;
    (own_key == sample.key && sample.observed_at == sample.row.observed_at).then_some((
        sample.source.as_str(),
        &sample.key,
        &sample.row,
    ))
}

/// An event with the source and the key it was saved under.
type SavedEvent<'a> = (&'a str, &'a str, &'a MysqlScheduledEvent);

pub type MysqlEventsSnapshot<Row> = culprit_protocol::scheduler::SchedulerSnapshot<MysqlEventsMetadata, Row>;

impl<Row: OwnRow> culprit_protocol::scheduler::SchedulerMetadata<Row> for MysqlEventsMetadata {
    fn accepts_snapshot(snapshot: &MysqlEventsSnapshot<Row>, read_complete: bool) -> bool {
        let events = snapshot.observations.iter().map(scheduled_event);
        snapshot.metadata.accepts(&snapshot.context, &snapshot.sources, events, read_complete)
    }
}

impl MysqlEventsMetadata {
    /// Whether these are the rows that the read counted. A row that isn't one of its events is `None`.
    fn accepts<'a>(
        &self,
        context: &NativeReadContext,
        sources: &[StateSourceCoverage],
        mut events: impl ExactSizeIterator<Item = Option<SavedEvent<'a>>>,
        read_complete: bool,
    ) -> bool {
        let [coverage] = sources else { return false };
        if !self.matches_context(context)
            || context.observed_from.len() > 64
            || context.observed_until.len() > 64
            || !self.matches_population(&context.observed_from, &context.observed_until, coverage.records, sources)
            || events.len() > MAX_EVENTS as usize
            || events.len() > coverage.records as usize
            || read_complete && events.len() != coverage.records as usize
        {
            return false;
        }
        let mut keys = BTreeSet::new();
        events.all(|event| {
            event.is_some_and(|(source, key, event)| {
                source == SOURCE
                    && self.admits_event(context, event)
                    && keys.insert(key)
                    && matches!(coverage.state, SourceState::Collected | SourceState::Partial)
                    && (!coverage.complete_scope || event.understood())
            })
        })
    }
}

/// Reopen the current retained envelope as the owner's read for Jobs presentation.
pub fn declared_event_read<Row: OwnRow>(
    snapshot: &MysqlEventsSnapshot<Row>,
    read_complete: bool,
) -> Result<EventsRead> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(invalid());
    }
    let description = description(&snapshot.context, &snapshot.metadata, &snapshot.sources)?;
    let rows = snapshot
        .observations
        .iter()
        .map(|sample| {
            let (source, key, row) = scheduled_event(sample).ok_or_else(invalid)?;
            Ok(Sample {
                source: SourceId::parse(source)?,
                key: key.to_owned(),
                observed_at: row.observed_at.clone(),
                row: row.clone(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(CapturedReadFields { description, rows, read_complete })
}

pub fn acquire_events(
    context: NativeReadContext,
    metadata: MysqlEventsMetadata,
    coverage: StateSourceCoverage,
    events: Vec<MysqlScheduledEvent>,
    budget: &CollectionBudget,
) -> Result<EventAcquisition> {
    let sources = vec![coverage];
    let read = capture_events(&context, &metadata, &sources, events, budget)?;
    let acquisition = EventAcquisition { context, metadata, sources, observations: read.rows };
    acquisition.is_valid().then_some(acquisition).ok_or_else(invalid)
}

/// Seal decoded native rows with the same scope and clock checks used for retained projection.
pub fn capture_events(
    context: &NativeReadContext,
    metadata: &MysqlEventsMetadata,
    sources: &[StateSourceCoverage],
    events: Vec<MysqlScheduledEvent>,
    budget: &CollectionBudget,
) -> Result<EventsRead> {
    let description = description(context, metadata, sources)?;
    let rows = events
        .into_iter()
        .map(|event| {
            Ok(Sample {
                source: description.source.clone(),
                key: event.key()?,
                observed_at: event.observed_at.clone(),
                row: event,
            })
        })
        .collect::<Result<_>>()?;
    let read = CapturedReadFields { description, rows, read_complete: true };
    validate_frame(&read, budget)?;
    Ok(read)
}

fn description(
    context: &NativeReadContext,
    metadata: &MysqlEventsMetadata,
    sources: &[StateSourceCoverage],
) -> Result<CollectionDescriptionFields<JobsScope>> {
    let database = context.target.database().ok_or_else(invalid)?;
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } = &context.partition else {
        return Err(invalid());
    };
    if member.kind != SharedResourceKind::Instance || context.database_writable != Some(metadata.database_writable) {
        return Err(invalid());
    }
    if !matches!(member.namespace.id.as_str(), "mysql-server" | crate::galera::MARIADB_SERVER_UID_NAMESPACE) {
        return Err(invalid());
    }
    let [coverage] = sources else { return Err(invalid()) };
    let observation = ObservationFrame::Snapshot {
        observed_from: UtcInstant::parse(&context.observed_from)?,
        observed_until: UtcInstant::parse(&context.observed_until)?,
        records: coverage.records,
        sources: vec![coverage.clone()],
    };
    Ok(CollectionDescriptionFields {
        target: database.clone().into(),
        partition: context.partition.clone(),
        source: SourceId::parse(SOURCE)?,
        observation,
        continuity: SourceContinuity::Unverified,
        scope: JobsScope {
            scheduler_setting: metadata.scheduler_setting,
            scheduler_observed_at: UtcInstant::parse(&metadata.scheduler_observed_at)?,
            database_event_visibility: metadata.database_event_visibility,
            layout: metadata.layout,
            session_time_zone: metadata.session_time_zone.clone(),
            database_writable: metadata.database_writable,
        },
    })
}
