//! A bounded retained-event observation, using the same native reader/parser as interactive deadlocks.
use crate::ActivityApproval;
use crate::{
    conn::Pool,
    deadlocks::{native, system_health},
    read::{NativeRead, ReadError, ReadSession, invalid_data, text},
};
use async_trait::async_trait;
use culprit_model::{
    Result, SharedResourceKind,
    time::{ObservationBounds, canonical_time},
};
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::{activity::profile::supports_builtin_census, deadlock_history::DeadlockHistoryHeader};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, CollectionStop, CollectionSubject, CollectionTarget, DeadlockEvent,
    EventHistoryDescription, NativeReadContext, SourcePartition, SourceShutdown, TelemetryStream,
};
use culprit_read::{NativeHistoryCapture, NativeProfileGuard};
type EventPage = CollectionReadFields<DeadlockEvent, String>;
use std::sync::Arc;
const ENVELOPE_ALLOWANCE: usize = 4096;
const SHARED_EVENT_ROWS: u32 = 50;
const SHARED_READER_QUERIES: u32 = 8;
const SHARED_QUERIES: u32 = SHARED_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const DATABASE_READER_QUERIES: u32 = 12;
const DATABASE_QUERIES: u32 = DATABASE_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const SHARED_TOTAL_BYTES: u32 = 16 * 1024 * 1024;
const SHARED_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const SHARED_TOTAL_TIMEOUT_MS: u32 = 15_000;

struct EventReader<R> {
    request: DeadlockSelection,
    host: String,
    port: u16,
    io: R,
    approval: Option<ActivityApproval>,
    record_size: fn(&DeadlockEvent) -> Result<usize>,
    initial_at: Option<String>,
    description: Option<DeadlockHistoryHeader>,
    owner: Option<EventOwner>,
    positions: Option<Vec<String>>,
    records: Vec<DeadlockEvent>,
    offset: usize,
}
enum EventOwner {
    Database { physical: String, session: Option<crate::deadlocks::ConfiguredDatabaseSession> },
    Instance { instance: Box<crate::instance::Context>, target: system_health::ConfiguredTarget },
}

pub fn shared_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(SHARED_EVENT_ROWS),
        max_snapshot_rows: requested.max_snapshot_rows.min(SHARED_EVENT_ROWS),
        max_pages: requested.max_pages.min(SHARED_EVENT_ROWS),
        total_bytes: requested.total_bytes.min(SHARED_TOTAL_BYTES),
        max_queries: requested.max_queries.min(SHARED_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(SHARED_STATEMENT_TIMEOUT_MS),
        total_timeout_ms: requested.total_timeout_ms.min(SHARED_TOTAL_TIMEOUT_MS),
        ..requested.clone()
    }
}

pub fn database_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(SHARED_EVENT_ROWS),
        max_snapshot_rows: requested.max_snapshot_rows.min(SHARED_EVENT_ROWS),
        max_pages: requested.max_pages.min(SHARED_EVENT_ROWS),
        total_bytes: requested.total_bytes.min(SHARED_TOTAL_BYTES),
        max_queries: requested.max_queries.min(DATABASE_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(SHARED_STATEMENT_TIMEOUT_MS),
        total_timeout_ms: requested.total_timeout_ms.min(SHARED_TOTAL_TIMEOUT_MS),
        ..requested.clone()
    }
}

pub struct DeadlockSelection {
    subject: CollectionSubject,
    bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    budget: CollectionBudget,
}

impl DeadlockSelection {
    pub fn new(
        subject: &CollectionSubject,
        from: &str,
        until: &str,
        budget: &CollectionBudget,
        profiled: bool,
    ) -> Result<Self> {
        subject.validate()?;
        budget.validate()?;
        let bounded = match subject {
            CollectionSubject::Shared { resource }
                if resource.engine == culprit_mssql_knowledge::ID && resource.kind == SharedResourceKind::Instance =>
            {
                shared_budget(budget)
            }
            CollectionSubject::Shared { .. } => {
                return Err(culprit_model::Error::new(
                    culprit_model::ErrorCode::Unsupported,
                    culprit_model::t!("collection.unsupported"),
                ));
            }
            CollectionSubject::Database => database_budget(budget),
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid_data()),
        };
        if profiled && &bounded != budget {
            return Err(invalid_data());
        }
        bounded.validate()?;
        let bounds = culprit_protocol::collector_fleet::bounded_history_bounds(
            from,
            until,
            culprit_protocol::MAX_HISTORY_WINDOW_SECONDS,
            || culprit_model::Error::invalid(culprit_model::t!("collection.invalid_interval")),
        )?;
        Ok(Self { subject: subject.clone(), bounds, budget: bounded })
    }
}
pub type DeadlockCapture = Box<
    dyn NativeHistoryCapture<
            Header = DeadlockHistoryHeader,
            Row = DeadlockEvent,
            Completion = bool,
            Work = crate::SourceReadMetrics,
        >,
>;
pub(crate) fn open(
    pool: Arc<Pool>,
    selection: DeadlockSelection,
    host: String,
    port: u16,
    approval: Option<ActivityApproval>,
    record_size: fn(&DeadlockEvent) -> Result<usize>,
) -> Result<DeadlockCapture> {
    let mut io = ReadSession::collection(pool, selection.budget.clone())?;
    if let Some(approval) = &approval {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(Box::new(EventReader::new(io, selection, host, port, approval, record_size)))
}
impl<R: NativeRead> EventReader<R> {
    fn new(
        io: R,
        request: DeadlockSelection,
        host: String,
        port: u16,
        approval: Option<ActivityApproval>,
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
            positions: None,
            records: vec![],
            offset: 0,
        }
    }
    fn profile(&self) -> Option<&NativeProfileGuard> {
        self.approval.as_ref().map(ActivityApproval::guard)
    }
    fn builtin(&self) -> bool {
        matches!(self.approval, Some(ActivityApproval::Builtin(_)))
    }
    fn check_platform(&self, edition: i64, major: u32) -> Result<()> {
        if self.builtin() && !supports_builtin_census(edition, major) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    async fn page(&mut self) -> Result<EventPage> {
        if self.positions.is_none() {
            self.load().await?;
        }
        let mut end = self.offset;
        let mut bytes = 0;
        while end < self.records.len() && end - self.offset < self.request.budget.page_rows as usize {
            let size = (self.record_size)(&self.records[end])? + ENVELOPE_ALLOWANCE;
            if bytes + size > self.request.budget.page_bytes as usize {
                break;
            }
            bytes += size;
            end += 1;
        }
        if end == self.offset && end < self.records.len() {
            return Ok(EventPage::Stopped(CollectionStop::ByteLimit));
        }
        let records = self.records[self.offset..end].to_vec();
        self.offset = end;
        Ok(EventPage::Page { records, next_cursor: (end < self.records.len()).then(|| end.to_string()) })
    }

    async fn read_native(&mut self) -> Result<Vec<native::Event>> {
        let description = self.description.as_ref().ok_or_else(invalid_data)?;
        let (from, until) = self.request.bounds;
        let limit = self.request.budget.max_snapshot_rows as usize + 1;
        let events = match self.owner.as_ref().ok_or_else(invalid_data)? {
            EventOwner::Database { session: Some(session), .. } => {
                let session = session.clone();
                let database = description.target.database().ok_or_else(invalid_data)?.database.clone();
                crate::resources::admit_resources(&mut self.io).await.map_err(ReadError::into_error)?;
                session.events(&mut self.io, &database, &from.to_rfc3339(), &until.to_rfc3339(), limit, false).await?
            }
            EventOwner::Database { session: None, .. } => vec![],
            EventOwner::Instance { target, .. } => {
                target.events(&mut self.io, &from.to_rfc3339(), &until.to_rfc3339(), limit, false).await?
            }
        };
        if events.len() > self.request.budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        Ok(events)
    }
    async fn load(&mut self) -> Result<()> {
        let events = self.read_native().await?;
        self.positions = Some(events.iter().map(|event| event.position.clone()).collect());
        for event in events {
            for (ordinal, graph) in event.graphs.into_iter().enumerate() {
                let mut row = DeadlockEvent {
                    position: event.position.clone(),
                    file_id: event.file_id.clone(),
                    file_offset: event.offset.clone(),
                    graph_ordinal: ordinal as u32,
                    at: event.at.clone(),
                    processes: graph.processes,
                    resources: graph.resources,
                    pattern: graph.pattern,
                };
                row.redact_in(self.io.engine().spec());
                self.records.push(row);
            }
        }
        if self.records.len() > self.request.budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        Ok(())
    }
}
#[async_trait]
impl<R: NativeRead> NativeHistoryCapture for EventReader<R> {
    type Header = DeadlockHistoryHeader;
    type Row = DeadlockEvent;
    type Completion = bool;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<DeadlockHistoryHeader> {
        if let Some(profile) = self.profile() {
            profile.ensure_active()?;
        }
        let (target, partition, initial_from, at, unavailable_error, owner) = match &self.request.subject {
            CollectionSubject::ConfiguredConnection { .. } => return Err(invalid_data()),
            CollectionSubject::Database => {
                profile::ensure_supported(&mut self.io).await?;
                self.check_platform(5, 12)?;
                let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
                let server = self.io.query(native::SERVER, vec![], 1).await.map_err(ReadError::into_error)?;
                let row = server.first().ok_or_else(invalid_data)?;
                if crate::read::integer(row, "edition")? != 5 || text(row, "db")? != database.database {
                    return Err(CollectionStop::SourceChanged.error());
                }
                let at = canonical_time(&text(row, "observed_at")?)?;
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
                let session = crate::deadlocks::ConfiguredDatabaseSession::probe(&mut self.io).await?;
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
                if !system_health::supported(&instance) {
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
                if self.builtin() {
                    target.ensure_bounded_footprint()?;
                }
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
        let value = DeadlockHistoryHeader {
            partition,
            target,
            history: EventHistoryDescription {
                from: from.to_rfc3339(),
                until: until.to_rfc3339(),
                observed_at: at,
                retained_from: None,
                history_complete: false,
                unavailable_error,
            },
        };
        self.initial_at = Some(initial_from);
        self.owner = Some(owner);
        self.description = Some(value.clone());
        Ok(value)
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn check_lifetime(&self) -> Result<()> {
        if let Some(profile) = self.profile() {
            profile.check_connection(self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<EventPage> {
        let expected = (self.offset > 0).then(|| self.offset.to_string());
        if stream != TelemetryStream::DeadlockEvents || cursor != expected.as_deref() {
            return Err(invalid_data());
        }
        self.page().await
    }
    async fn recheck(&mut self) -> Result<bool> {
        if let Some(profile) = self.profile() {
            profile.ensure_active()?;
            profile.check_connection(self.io.connection_generation())?;
        }
        let database_owner = match self.owner.as_ref().ok_or_else(invalid_data)? {
            EventOwner::Database { physical, session } => Some((physical.clone(), session.clone())),
            EventOwner::Instance { .. } => None,
        };
        if let Some((expected, original_session)) = database_owner {
            let (database, physical) = profile::identity(&mut self.io, &self.host, self.port).await?;
            if expected != physical
                || self.description.as_ref().is_none_or(|description| description.target.database() != Some(&database))
            {
                return Ok(false);
            }
            if let Some(profile) = self.profile().cloned() {
                let server = self.io.query(native::SERVER, vec![], 1).await.map_err(ReadError::into_error)?;
                let row = server.first().ok_or_else(invalid_data)?;
                if crate::read::integer(row, "edition")? != 5 || text(row, "db")? != database.database {
                    return Ok(false);
                }
                let final_at = canonical_time(&text(row, "observed_at")?)?;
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
            return match original_session {
                Some(original_session) => {
                    crate::resources::admit_resources(&mut self.io).await.map_err(ReadError::into_error)?;
                    let Some(current_session) =
                        crate::deadlocks::ConfiguredDatabaseSession::probe(&mut self.io).await?
                    else {
                        return Ok(false);
                    };
                    if current_session != original_session {
                        return Ok(false);
                    }
                    let (from, until) = self.request.bounds;
                    let limit = self.request.budget.max_snapshot_rows as usize + 1;
                    let events = current_session
                        .events(&mut self.io, &database.database, &from.to_rfc3339(), &until.to_rfc3339(), limit, false)
                        .await?;
                    if events.len() > self.request.budget.max_snapshot_rows as usize {
                        return Err(CollectionStop::RowLimit.error());
                    }

                    Ok(self.positions.as_ref()
                        == Some(&events.into_iter().map(|event| event.position).collect::<Vec<_>>()))
                }
                None => {
                    let current_session = crate::deadlocks::ConfiguredDatabaseSession::probe(&mut self.io).await?;

                    Ok(current_session.is_none() && self.positions.as_deref() == Some(&[]))
                }
            };
        }
        let events = self.read_native().await?;
        let EventOwner::Instance { instance: original, target: original_target } =
            self.owner.as_ref().ok_or_else(invalid_data)?
        else {
            return Err(invalid_data());
        };
        let current_target = system_health::ConfiguredTarget::read(&mut self.io).await?;
        if self.builtin() {
            current_target.ensure_bounded_footprint()?;
        }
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

        Ok(owner_matches
            && self.positions.as_ref() == Some(&events.into_iter().map(|event| event.position).collect::<Vec<_>>()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
fn record_size(event: &DeadlockEvent) -> Result<usize> {
    serde_json::to_vec(event).map(|bytes| bytes.len()).map_err(|_| invalid_data())
}

#[cfg(test)]
fn fixture<R: NativeRead>(
    io: R,
    subject: &CollectionSubject,
    from: &str,
    until: &str,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<EventReader<R>> {
    fixture_with_approval(io, subject, from, until, budget, host, port, None)
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn fixture_with_approval<R: NativeRead>(
    io: R,
    subject: &CollectionSubject,
    from: &str,
    until: &str,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    approval: Option<ActivityApproval>,
) -> Result<EventReader<R>> {
    let selection = DeadlockSelection::new(subject, from, until, budget, approval.is_some())?;
    Ok(EventReader::new(io, selection, host, port, approval, record_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        resources::test_support::{FakeRead, latest_row, replace},
        value::{Rec, Val},
    };
    const FROM: &str = "2020-01-01T06:00:00Z";
    const UNTIL: &str = "2020-01-01T06:01:00Z";
    fn budget() -> CollectionBudget {
        CollectionBudget { page_rows: 1, ..Default::default() }
    }
    fn identity() -> Rec {
        Rec::of(&[
            ("database_name", Val::Text("db".into())),
            ("incarnation", Val::Text("logical".into())),
            ("physical_incarnation", Val::Text("physical".into())),
            ("updateability", Val::Text("READ_WRITE".into())),
        ])
    }
    fn server() -> Rec {
        Rec::of(&[
            ("edition", Val::Int(5)),
            ("db", Val::Text("db".into())),
            ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ])
    }
    fn event(offset: u64) -> String {
        crate::deadlocks::database_test_support::event(offset)
    }
    fn pressure() -> Rec {
        replace(
            &latest_row("2020-01-01T06:01:45Z"),
            &[
                ("avg_instance_cpu_percent", Val::Float(10.0)),
                ("max_worker_percent", Val::Float(10.0)),
                ("avg_log_write_percent", Val::Float(10.0)),
            ],
        )
    }
    fn replies(events: Vec<String>, verified: Vec<String>) -> FakeRead {
        use crate::deadlocks::database_test_support::{configuration, target};
        FakeRead::new(vec![
            Ok(vec![server()]),
            Ok(vec![identity()]),
            Ok(vec![server()]),
            Ok(vec![configuration()]),
            Ok(vec![pressure()]),
            Ok(vec![target(&events)]),
            Ok(vec![identity()]),
            Ok(vec![pressure()]),
            Ok(vec![configuration()]),
            Ok(vec![target(&verified)]),
        ])
    }
    #[tokio::test]
    async fn bounded_event_pages_recheck_native_membership_and_never_claim_complete_retention() {
        let mut source = fixture(
            replies(vec![event(1), event(2)], vec![event(1), event(2)]),
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &budget(),
            "host".into(),
            1433,
        )
        .unwrap();
        let header = source.observe().await.unwrap();
        assert!(!header.history.history_complete);
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
        else {
            panic!("page")
        };
        assert_eq!(records.len(), 1);
        let encoded = serde_json::to_string(&records).unwrap();
        for canary in ["private-deadlock-canary", "private-host", "private-user"] {
            assert!(!encoded.contains(canary));
        }
        assert!(next_cursor.is_some());
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, next_cursor.as_deref()).await.unwrap()
        else {
            panic!("page")
        };
        assert_eq!(records.len(), 1);
        assert!(next_cursor.is_none());
        assert!(source.recheck().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    #[tokio::test]
    async fn late_or_changed_events_prevent_complete_observation_commit() {
        let mut source = fixture(
            replies(vec![event(1)], vec![event(1), event(2)]),
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &budget(),
            "host".into(),
            1433,
        )
        .unwrap();
        source.observe().await.unwrap();
        source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap();
        assert!(!source.recheck().await.unwrap());
    }
    #[tokio::test]
    async fn exceeding_the_native_event_cap_does_not_turn_latest_n_into_successful_history() {
        let mut limited = budget();
        limited.max_snapshot_rows = 1;
        let mut source = fixture(
            replies(vec![event(1), event(2)], vec![]),
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &limited,
            "host".into(),
            1433,
        )
        .unwrap();
        source.observe().await.unwrap();
        let error = source.read_page(TelemetryStream::DeadlockEvents, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    }

    #[tokio::test]
    async fn cancelling_a_target_read_retains_the_native_owner_until_explicit_close() {
        let mut io = replies(vec![event(1)], vec![]).pause_on_query(6);
        io.shutdown = SourceShutdown::Unconfirmed;
        let mut source =
            fixture(io, &CollectionSubject::Database, FROM, UNTIL, &budget(), "host".into(), 1433).unwrap();
        source.observe().await.unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                source.read_page(TelemetryStream::DeadlockEvents, None),
            )
            .await
            .is_err()
        );
        assert_eq!(source.io.calls.len(), 6);
        assert_eq!(source.io.closed, 0);
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(source.io.closed, 1);
    }

    async fn database_approval(
        active: impl Fn() -> bool + Send + Sync + 'static,
    ) -> (CollectionBudget, ActivityApproval) {
        let bounded = database_budget(&budget());
        let mut original = FakeRead::new(vec![Ok(vec![identity()])]);
        let (database, _) = profile::identity(&mut original, "host", 1433).await.unwrap();
        let approval =
            crate::telemetry::scripted_profile::builtin(database.into(), SourcePartition::Target, Some(true), active);
        (bounded, approval)
    }

    #[tokio::test]
    async fn revoked_approval_blocks_subsequent_lifetime_checks_without_sending_sql() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let active = Arc::new(AtomicBool::new(true));
        let admission = active.clone();
        let (bounded, approval) = database_approval(move || admission.load(Ordering::Acquire)).await;
        let io = replies(vec![event(1), event(2)], vec![]).with_generation(1);
        let mut source = fixture_with_approval(
            io,
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &bounded,
            "host".into(),
            1433,
            Some(approval),
        )
        .unwrap();
        source.observe().await.unwrap();
        let EventPage::Page { records, next_cursor: Some(_) } =
            source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
        else {
            panic!("expected a buffered second page")
        };
        assert_eq!(records.len(), 1);
        let queries = source.query_count();
        active.store(false, Ordering::Release);
        let error = source.check_lifetime().unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), queries);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    #[tokio::test]
    async fn unconfigured_database_session_records_unavailable_coverage_under_standard_without_claiming_empty_history()
    {
        let (bounded, approval) = database_approval(|| true).await;
        let io = FakeRead::new(vec![
            Ok(vec![server()]),
            Ok(vec![identity()]),
            Ok(vec![server()]),
            Ok(vec![]),
            Ok(vec![identity()]),
            Ok(vec![replace(&server(), &[("observed_at", Val::Text("2020-01-01T06:02:05Z".into()))])]),
            Ok(vec![]),
        ])
        .with_generation(1);
        let mut source = fixture_with_approval(
            io,
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &bounded,
            "host".into(),
            1433,
            Some(approval),
        )
        .unwrap();
        let header = source.observe().await.unwrap();
        assert_eq!(header.history.unavailable_error, Some(culprit_model::ErrorCode::Unsupported));
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
        else {
            panic!("empty unavailable page")
        };
        assert!(records.is_empty());
        assert!(next_cursor.is_none());
        assert!(source.recheck().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[cfg(test)]
mod shared_tests;
