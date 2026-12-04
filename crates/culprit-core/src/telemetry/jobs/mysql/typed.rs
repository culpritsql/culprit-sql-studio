//! Assemble the typed event read from the authenticated native context. The current snapshot and archive union
//! still carry the Core envelope and its acquisition keys.

use super::*;
use culprit_model::{SourceId, UtcInstant, identity};
use culprit_mysql_knowledge::{
    jobs::{self, EventRow, JobsScope, ScheduledEvents},
    reads::{DeclaredRead, Flavor, ReadScope},
};
use culprit_protocol::{CapturedRead, CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};

macro_rules! event_enum {
    ($value:expr, $owner:ident, $native:ident; $($variant:ident),+ $(,)?) => {
        match $value { $($owner::$variant => $native::$variant,)+ }
    };
}

use jobs::{EventType, Layout, SchedulerSetting, Status};

fn owner_event(event: &MysqlScheduledEvent) -> Result<EventRow> {
    Ok(EventRow {
        observed_at: UtcInstant::parse(&event.observed_at)?,
        schema: event.schema.clone(),
        name: event.name.clone(),
        status: event.status.map(|status| {
            event_enum!(status, MysqlEventStatus, Status; Enabled, Disabled, ReplicaSideDisabled, SlavesideDisabled, Unknown)
        }),
        event_type: event.event_type.map(|kind| event_enum!(kind, MysqlEventType, EventType; OneTime, Recurring, Unknown)),
        time_zone: event.time_zone.clone(),
        interval_value: event.interval_value.clone(),
        interval_field: event.interval_field.clone(),
        execute_at_without_offset: event.execute_at_without_offset.clone(),
        starts_without_offset: event.starts_without_offset.clone(),
        ends_without_offset: event.ends_without_offset.clone(),
        last_started_without_offset: event.last_started_without_offset.clone(),
        created_without_offset: event.created_without_offset.clone(),
        altered_without_offset: event.altered_without_offset.clone(),
    })
}

fn wire_event(event: EventRow) -> MysqlScheduledEvent {
    MysqlScheduledEvent {
        observed_at: event.observed_at.into(),
        schema: event.schema,
        name: event.name,
        status: event.status.map(|status| {
            event_enum!(status, Status, MysqlEventStatus; Enabled, Disabled, ReplicaSideDisabled, SlavesideDisabled, Unknown)
        }),
        event_type: event.event_type.map(|kind| event_enum!(kind, EventType, MysqlEventType; OneTime, Recurring, Unknown)),
        time_zone: event.time_zone,
        interval_value: event.interval_value,
        interval_field: event.interval_field,
        execute_at_without_offset: event.execute_at_without_offset,
        starts_without_offset: event.starts_without_offset,
        ends_without_offset: event.ends_without_offset,
        last_started_without_offset: event.last_started_without_offset,
        created_without_offset: event.created_without_offset,
        altered_without_offset: event.altered_without_offset,
    }
}

pub fn declared_event_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&(ScheduledEvents::READ.budget)())
}

fn native_identity(id: &NativeIdentity) -> identity::NativeIdentity {
    identity::NativeIdentity { id: id.id.clone(), qualifiers: id.qualifiers.clone() }
}

fn description(
    context: &NativeReadContext,
    metadata: &MysqlEventsMetadata,
    sources: &[StateSourceCoverage],
) -> Result<CollectionDescriptionFields<JobsScope>> {
    let database = context.target.database().ok_or_else(invalid)?.clone();
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) } = &context.partition else {
        return Err(invalid());
    };
    if member.kind != SharedResourceKind::Instance || context.database_writable != Some(metadata.database_writable) {
        return Err(invalid());
    }
    let flavor = match member.namespace.id.as_str() {
        "mysql-server" => Flavor::Mysql,
        MARIADB_SERVER_UID_NAMESPACE => Flavor::Mariadb,
        _ => return Err(invalid()),
    };
    let member = identity::SharedResourceIdentity {
        engine: member.engine.clone(),
        kind: identity::SharedResourceKind::Instance,
        namespace: native_identity(&member.namespace),
        native: native_identity(&member.native),
    };
    let [coverage] = sources else { return Err(invalid()) };
    let observation = ObservationFrame::Snapshot {
        observed_from: UtcInstant::parse(&context.observed_from)?,
        observed_until: UtcInstant::parse(&context.observed_until)?,
        records: coverage.records,
        sources: vec![coverage.clone()],
    };
    Ok(CollectionDescriptionFields {
        target: database.clone().into(),
        partition: culprit_protocol::SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some(epoch.clone()) },
        source: ScheduledEvents::READ.source_id()?,
        observation,
        continuity: culprit_model::SourceContinuity::Unverified,
        scope: JobsScope {
            native: ReadScope { database: Some(database), member: Some(member), flavor, group_id: None },
            scheduler_setting: metadata.scheduler_setting.map(|setting| {
                event_enum!(setting, MysqlEventSchedulerSetting, SchedulerSetting; On, Off, Disabled, Unknown)
            }),
            scheduler_observed_at: UtcInstant::parse(&metadata.scheduler_observed_at)?,
            database_event_visibility: metadata.database_event_visibility,
            layout: event_enum!(metadata.layout, MysqlEventCatalogLayout, Layout; Available, Unsupported, PermissionDenied, ReadFailed),
            session_time_zone: metadata.session_time_zone.clone(),
            database_writable: metadata.database_writable,
        },
    })
}

impl MysqlEventsSnapshot {
    /// Build the current saved envelope after the provider has authenticated the member and acquisition clocks.
    pub fn from_event_rows(
        context: NativeReadContext,
        metadata: MysqlEventsMetadata,
        coverage: StateSourceCoverage,
        events: Vec<EventRow>,
        budget: &CollectionBudget,
    ) -> Result<Self> {
        let sources = vec![coverage];
        let description = description(&context, &metadata, &sources)?;
        let rows = events
            .into_iter()
            .map(|event| {
                let key = serde_json::to_vec(&(&event.schema, &event.name)).map_err(|_| invalid())?;
                Ok(Sample {
                    source: description.source.clone(),
                    key: digest(&key),
                    observed_at: event.observed_at.clone(),
                    row: event,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let read: CapturedRead<ScheduledEvents> = CapturedReadFields { description, rows, read_complete: true };
        jobs::validate_frame(&read, budget)?;
        let observations = read
            .rows
            .into_iter()
            .map(|sample| {
                crate::Observation::sample(
                    MYSQL_SCHEDULED_EVENTS_SOURCE,
                    sample.key,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                        crate::facts::MysqlFact::MysqlScheduledEvent(Box::new(wire_event(sample.row))),
                    )),
                )
            })
            .collect();
        let snapshot = Self { context, metadata, sources, observations };
        snapshot.is_valid_read(true).then_some(snapshot).ok_or_else(invalid)
    }

    /// Reopen the current retained envelope as the owner's read for Jobs presentation.
    pub fn declared_read(&self, read_complete: bool) -> Result<CapturedRead<ScheduledEvents>> {
        if !self.is_valid_read(read_complete) {
            return Err(invalid());
        }
        let description = description(&self.context, &self.metadata, &self.sources)?;
        let rows = self
            .observations
            .iter()
            .map(|sample| {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                    crate::facts::MysqlFact::MysqlScheduledEvent(event),
                )) = &sample.body
                else {
                    return Err(invalid());
                };
                let row = owner_event(event)?;
                Ok(Sample {
                    source: SourceId::parse(sample.source.as_str())?,
                    key: sample.key.clone(),
                    observed_at: row.observed_at.clone(),
                    row,
                })
            })
            .collect::<Result<_>>()?;
        Ok(CapturedReadFields { description, rows, read_complete })
    }
}
