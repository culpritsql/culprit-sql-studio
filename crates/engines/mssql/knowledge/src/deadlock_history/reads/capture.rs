//! Read a bounded retained-event window and verify its original owner before publication.
use super::{ConfiguredDatabaseSession, continued::Limits, native, native::Covered, system_health};
use crate::{
    activity::profile::ActivityReadApproval,
    database_identity::profile,
    deadlock_history::DeadlockHistoryHeader,
    reads::DeclaredRecipe,
    resources::reads::{admission::admit_resources, instance_admission::admit_instance_resources},
    row::{integer, invalid_data, text},
    session::{ReadError, SqlServerSession},
};
use culprit_model::{
    OriginalDigest, Result, SharedResourceKind,
    time::{ObservationBounds, canonical_time},
};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, CollectionStop, CollectionSubject, CollectionTarget, DeadlockEvent,
    EventHistoryDescription, NativeReadContext, SourcePartition, SourceShutdown, TelemetryStream,
    text_query::ReadBinding,
};
use std::sync::Arc;
type EventPage = CollectionReadFields<DeadlockEvent, String>;
type Approval = ActivityReadApproval<Arc<dyn ReadBinding>>;
const ENVELOPE_ALLOWANCE: usize = 4096;

pub struct EventRequest {
    subject: CollectionSubject,
    bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    after: Option<String>,
    budget: CollectionBudget,
}

impl EventRequest {
    /// `after` is where the last read of these events ended, in the words of its answer.
    pub fn new(
        subject: &CollectionSubject,
        from: &str,
        until: &str,
        after: Option<&str>,
        budget: CollectionBudget,
    ) -> Result<Self> {
        subject.validate()?;
        budget.validate()?;
        match subject {
            CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance => {}
            CollectionSubject::Database => {}
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid_data()),
            CollectionSubject::Shared { .. } => {
                return Err(culprit_model::Error::new(
                    culprit_model::ErrorCode::Unsupported,
                    culprit_model::t!("collection.unsupported"),
                ));
            }
        }
        let bounds = culprit_protocol::collector_fleet::bounded_history_bounds(
            from,
            until,
            culprit_protocol::MAX_HISTORY_WINDOW_SECONDS,
            || culprit_model::Error::invalid(culprit_model::t!("collection.invalid_interval")),
        )?;
        Ok(Self { subject: subject.clone(), bounds, after: after.map(str::to_owned), budget })
    }

    pub fn budget(&self) -> &CollectionBudget {
        &self.budget
    }
}
pub struct EventRead<R> {
    request: EventRequest,
    host: String,
    port: u16,
    io: R,
    approval: Option<Approval>,
    record_size: fn(&DeadlockEvent) -> Result<usize>,
    initial_at: Option<String>,
    description: Option<DeadlockHistoryHeader>,
    owner: Option<EventOwner>,
    /// What was read, so that a second read can tell whether it's still there unchanged.
    proofs: Option<Vec<OriginalDigest>>,
    /// Why the events couldn't be read. The first page says it, because only then does somebody ask for them.
    refused: Option<culprit_model::Error>,
    records: Vec<DeadlockEvent>,
    offset: usize,
}
enum EventOwner {
    Database { physical: String, session: Option<ConfiguredDatabaseSession> },
    Instance { instance: Box<crate::instance::Context>, target: system_health::ConfiguredTarget },
}

impl<R: SqlServerSession> EventRead<R> {
    pub fn new(
        io: R,
        request: EventRequest,
        host: String,
        port: u16,
        approval: Option<Approval>,
        record_size: fn(&DeadlockEvent) -> Result<usize>,
    ) -> Self {
        Self {
            request,
            host,
            port,
            io,
            approval,
            record_size,
            initial_at: None,
            description: None,
            owner: None,
            proofs: None,
            refused: None,
            records: vec![],
            offset: 0,
        }
    }
    pub fn session(&self) -> &R {
        &self.io
    }
    fn profile(&self) -> Option<&Arc<dyn ReadBinding>> {
        self.approval.as_ref().map(Approval::guard)
    }
    fn retire_observation(&mut self) {
        self.initial_at = None;
        self.description = None;
        self.owner = None;
        self.proofs = None;
        self.refused = None;
        self.records.clear();
        self.offset = 0;
    }
    fn check_platform(&self, edition: i64, major: u32) -> Result<()> {
        self.approval.as_ref().map_or(Ok(()), |approval| approval.check_release(edition, major))
    }
    fn page(&mut self) -> Result<EventPage> {
        if let Some(error) = self.refused.take() {
            return Err(error);
        }
        if self.proofs.is_none() {
            return Err(invalid_data());
        }
        let mut end = self.offset;
        let mut bytes = 0usize;
        while end < self.records.len() && end - self.offset < self.request.budget.page_rows as usize {
            let size = (self.record_size)(&self.records[end])?.saturating_add(ENVELOPE_ALLOWANCE);
            if bytes.saturating_add(size) > self.request.budget.page_bytes as usize {
                break;
            }
            bytes += size;
            end += 1;
        }
        if end == self.offset && end < self.records.len() {
            return Ok(EventPage::Stopped(CollectionStop::ByteLimit));
        }
        self.check_lifetime()?;
        let records = self.records[self.offset..end].to_vec();
        self.offset = end;
        Ok(EventPage::Page { records, next_cursor: (end < self.records.len()).then(|| end.to_string()) })
    }

    async fn database_clock(&mut self, database: &str) -> Result<Option<String>> {
        let server = self.io.query(native::SERVER, vec![], 1).await.map_err(ReadError::into_error)?;
        let [row] = server.as_slice() else { return Err(invalid_data()) };
        if integer(row, "edition")? != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            || text(row, "db")? != database
        {
            return Ok(None);
        }
        Ok(Some(canonical_time(&text(row, "observed_at")?)?))
    }

    async fn read_native(&mut self) -> Result<Covered> {
        let (from, until) = self.request.bounds;
        let deadlocks = self.request.budget.max_snapshot_rows as usize;
        let covered = match self.owner.as_mut().ok_or_else(invalid_data)? {
            EventOwner::Database { physical, session: Some(session) } => {
                admit_resources(&mut self.io).await.map_err(ReadError::into_error)?;
                session
                    .events(&mut self.io, physical, &from.to_rfc3339(), &until.to_rfc3339())
                    .await
                    .map_err(|failure| failure.error)?
            }
            EventOwner::Database { session: None, .. } => Covered::default(),
            EventOwner::Instance { instance, target } => {
                admit_instance_resources(&mut self.io).await.map_err(ReadError::into_error)?;
                // Half of the read's bytes, so that its other answers have room too.
                let CollectionBudget { page_bytes, total_bytes, .. } = self.request.budget;
                let limits = Limits { deadlocks, bytes: total_bytes / 2, answer_bytes: page_bytes };
                let epoch = target.capture_epoch(instance)?;
                let after = self.request.after.as_deref();
                target.new_events(&mut self.io, &epoch, after, self.request.bounds, limits).await?
            }
        };
        if covered.events.len() > deadlocks {
            return Err(CollectionStop::RowLimit.error());
        }
        Ok(covered)
    }
    fn is_unchanged(&self, events: &[native::Event]) -> bool {
        self.proofs.as_ref().is_some_and(|original| original.iter().eq(events.iter().map(|event| &event.proof)))
    }

    /// Read the events and say in the header which part of the window they cover.
    async fn load(&mut self, history: &mut EventHistoryDescription) -> Result<()> {
        let Covered { events, retained_from, read_until, next } = self.read_native().await?;
        let proofs = events.iter().map(|event| event.proof.clone()).collect();
        let mut records = Vec::new();
        for event in events {
            for graph in event.graphs {
                if records.len() >= self.request.budget.max_snapshot_rows as usize {
                    return Err(CollectionStop::RowLimit.error());
                }
                let mut row = DeadlockEvent {
                    position: graph.id,
                    file_id: event.file_id.clone(),
                    file_offset: event.offset.clone(),
                    graph_ordinal: 0,
                    at: event.at.clone(),
                    processes: graph.processes,
                    resources: graph.resources,
                    pattern: graph.pattern,
                };
                row.redact_in(self.io.engine().spec());
                records.push(row);
            }
        }
        DeadlockEvent::number_look_alikes(&mut records);
        self.proofs = Some(proofs);
        self.records = records;
        (history.retained_from, history.read_until, history.next) = (retained_from, read_until, next);
        Ok(())
    }

    pub async fn observe(&mut self) -> Result<DeadlockHistoryHeader> {
        self.retire_observation();
        if let Some(profile) = self.profile() {
            profile.ensure_active()?;
        }
        let (target, partition, initial_from, at, unavailable_error, owner) = match &self.request.subject {
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid_data()),
            CollectionSubject::Database => {
                profile::ensure_offered(&mut self.io, super::database::DatabaseDeadlocks::RECIPE.editions).await?;
                self.check_platform(5, 12)?;
                let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
                let at = self
                    .database_clock(&database.database)
                    .await?
                    .ok_or_else(|| CollectionStop::SourceChanged.error())?;
                let target: CollectionTarget = database.into();
                if let Some(profile) = self.profile() {
                    profile.bind_native(
                        &NativeReadContext {
                            target: target.clone(),
                            partition: SourcePartition::Target,
                            observed_from: at.clone(),
                            observed_until: at.clone(),
                            database_writable: Some(true),
                        },
                        self.io.connection_generation(),
                    )?;
                }
                let session = ConfiguredDatabaseSession::probe(&mut self.io).await?;
                let unavailable_error = session.is_none().then_some(culprit_model::ErrorCode::Unsupported);
                (
                    target,
                    SourcePartition::Target,
                    at.clone(),
                    at,
                    unavailable_error,
                    EventOwner::Database { physical, session },
                )
            }
            CollectionSubject::Shared { .. } => {
                let (instance, initial_at) = crate::instance::read(&mut self.io).await?;
                if !instance.supports_system_health() {
                    return Err(culprit_model::Error::new(
                        culprit_model::ErrorCode::Unsupported,
                        culprit_model::t!("collection.unsupported"),
                    ));
                }
                self.check_platform(instance.engine_edition(), instance.major)?;
                let resource = CollectionTarget::Shared(instance.identity.clone());
                if !self.request.subject.accepts(&resource) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let target = system_health::ConfiguredTarget::read(&mut self.io).await?;
                if ObservationBounds::new(&initial_at, target.observed_at()).is_none() {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let partition = SourcePartition::InstanceLocal {
                    member: Some(instance.identity.clone()),
                    epoch: Some(target.capture_epoch(&instance)?),
                };
                let at = target.observed_at().to_owned();
                if let Some(profile) = self.profile() {
                    profile.bind_native(
                        &NativeReadContext {
                            target: resource.clone(),
                            partition: partition.clone(),
                            observed_from: initial_at.clone(),
                            observed_until: at.clone(),
                            database_writable: None,
                        },
                        self.io.connection_generation(),
                    )?;
                }
                (
                    resource,
                    partition,
                    initial_at,
                    at,
                    None,
                    EventOwner::Instance { instance: Box::new(instance), target },
                )
            }
        };
        let (from, until) = self.request.bounds;
        let mut value = DeadlockHistoryHeader {
            partition,
            target,
            history: EventHistoryDescription {
                from: from.to_rfc3339(),
                until: until.to_rfc3339(),
                observed_at: at,
                retained_from: None,
                history_complete: false,
                read_until: None,
                next: None,
                unavailable_error,
            },
        };
        self.initial_at = Some(initial_from);
        self.owner = Some(owner);
        self.refused = self.load(&mut value.history).await.err();
        self.description = Some(value.clone());
        Ok(value)
    }
    pub fn check_lifetime(&self) -> Result<()> {
        if let Some(profile) = self.profile() {
            profile.check_connection(self.io.connection_generation())?;
        }
        Ok(())
    }
    pub async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<EventPage> {
        self.check_lifetime()?;
        let expected = (self.offset > 0).then(|| self.offset.to_string());
        if stream != TelemetryStream::DeadlockEvents || cursor != expected.as_deref() {
            return Err(invalid_data());
        }
        self.page()
    }
    pub async fn recheck(&mut self) -> Result<bool> {
        if let Some(profile) = self.profile() {
            profile.ensure_active()?;
            profile.check_connection(self.io.connection_generation())?;
        }
        let database_owner = match self.owner.as_ref().ok_or_else(invalid_data)? {
            EventOwner::Database { physical, session } => Some((physical.clone(), session.is_some())),
            EventOwner::Instance { .. } => None,
        };
        if let Some((expected, configured)) = database_owner {
            let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
            if expected != physical
                || self.description.as_ref().is_none_or(|description| description.target.database() != Some(&database))
            {
                return Ok(false);
            }
            if let Some(profile) = self.profile().cloned() {
                let Some(final_at) = self.database_clock(&database.database).await? else { return Ok(false) };
                let initial_at = self.initial_at.as_ref().ok_or_else(invalid_data)?;
                if ObservationBounds::new(initial_at, &final_at).is_none() {
                    return Ok(false);
                }
                profile.verify_final(
                    &NativeReadContext {
                        target: database.clone().into(),
                        partition: SourcePartition::Target,
                        observed_from: initial_at.clone(),
                        observed_until: final_at,
                        database_writable: Some(true),
                    },
                    self.io.connection_generation(),
                )?;
            }
            if !configured {
                let current_session = ConfiguredDatabaseSession::probe(&mut self.io).await?;
                return Ok(current_session.is_none() && self.proofs.as_deref() == Some(&[]));
            }
            return match self.read_native().await {
                Ok(covered) => Ok(self.is_unchanged(&covered.events)),
                Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
                Err(error) => Err(error),
            };
        }
        // SQL Server only adds to its files. So the events that were read stay the same ones, and what can change is the
        // server behind the connection and the configuration of the files.
        let EventOwner::Instance { instance: original, target: original_target } =
            self.owner.as_ref().ok_or_else(invalid_data)?
        else {
            return Err(invalid_data());
        };
        let current_target = system_health::ConfiguredTarget::read(&mut self.io).await?;
        let (current, at) = crate::instance::read(&mut self.io).await?;
        let owner_matches = original.as_ref() == &current
            && original_target.confirmed_by(&current_target)
            && ObservationBounds::new(current_target.observed_at(), &at).is_some();
        if owner_matches && let Some(profile) = self.profile() {
            let initial_at = self.initial_at.as_ref().ok_or_else(invalid_data)?;
            let partition = SourcePartition::InstanceLocal {
                member: Some(current.identity.clone()),
                epoch: Some(current_target.capture_epoch(&current)?),
            };
            profile.verify_final(
                &NativeReadContext {
                    target: CollectionTarget::Shared(current.identity),
                    partition,
                    observed_from: initial_at.clone(),
                    observed_until: at,
                    database_writable: None,
                },
                self.io.connection_generation(),
            )?;
        }

        Ok(owner_matches && self.refused.is_none() && self.proofs.is_some())
    }
    pub async fn close(&mut self) -> SourceShutdown {
        self.retire_observation();
        self.io.close().await
    }
}
