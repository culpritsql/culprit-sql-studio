//! Manage the original connection, budget and work counters of a retained-event read.
use crate::{
    ActivityApproval,
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use async_trait::async_trait;
use culprit_model::Result;
#[cfg(test)]
use culprit_model::SharedResourceKind;
#[cfg(test)]
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::deadlock_history::{
    DeadlockHistoryHeader,
    reads::capture::{EventRead, EventRequest},
};
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, CollectionSubject, DeadlockEvent, SourceShutdown, TelemetryStream,
};
#[cfg(test)]
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};
use culprit_read::NativeHistoryCapture;
use std::sync::Arc;
type EventPage = CollectionReadFields<DeadlockEvent, String>;

const SHARED_EVENT_ROWS: u32 = 50;
const SHARED_READER_QUERIES: u32 = 8;
const SHARED_QUERIES: u32 = SHARED_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const DATABASE_READER_QUERIES: u32 = 12;
const DATABASE_QUERIES: u32 = DATABASE_READER_QUERIES + crate::read::ReadSession::SESSION_SETUP_QUERIES;
const SHARED_TOTAL_BYTES: u32 = 16 * 1024 * 1024;
const SHARED_STATEMENT_TIMEOUT_MS: u32 = 1_000;
const SHARED_TOTAL_TIMEOUT_MS: u32 = 15_000;

pub fn shared_budget(requested: &CollectionBudget) -> CollectionBudget {
    event_budget(requested, SHARED_QUERIES)
}
pub fn database_budget(requested: &CollectionBudget) -> CollectionBudget {
    event_budget(requested, DATABASE_QUERIES)
}
fn event_budget(requested: &CollectionBudget, query_limit: u32) -> CollectionBudget {
    CollectionBudget {
        page_rows: requested.page_rows.min(SHARED_EVENT_ROWS),
        max_snapshot_rows: requested.max_snapshot_rows.min(SHARED_EVENT_ROWS),
        max_pages: requested.max_pages.min(SHARED_EVENT_ROWS),
        total_bytes: requested.total_bytes.min(SHARED_TOTAL_BYTES),
        max_queries: requested.max_queries.min(query_limit),
        statement_timeout_ms: requested.statement_timeout_ms.min(SHARED_STATEMENT_TIMEOUT_MS),
        total_timeout_ms: requested.total_timeout_ms.min(SHARED_TOTAL_TIMEOUT_MS),
        ..requested.clone()
    }
}

pub struct DeadlockSelection(EventRequest);
impl DeadlockSelection {
    pub fn new(
        subject: &CollectionSubject,
        from: &str,
        until: &str,
        budget: &CollectionBudget,
        profiled: bool,
    ) -> Result<Self> {
        budget.validate()?;
        let bounded = if matches!(subject, CollectionSubject::Database) {
            database_budget(budget)
        } else {
            shared_budget(budget)
        };
        if profiled && &bounded != budget {
            return Err(invalid_data());
        }
        EventRequest::new(subject, from, until, bounded).map(Self)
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
    let mut io = ReadSession::collection(pool, selection.0.budget().clone())?;
    if let Some(approval) = &approval {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(Box::new(EventReader::new(io, selection, host, port, approval, record_size)))
}

struct EventReader<R> {
    read: EventRead<R>,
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
            read: EventRead::new(
                io,
                request.0,
                host,
                port,
                approval.as_ref().map(ActivityApproval::binding),
                record_size,
            ),
        }
    }
}
#[async_trait]
impl<R: NativeRead> NativeHistoryCapture for EventReader<R> {
    type Header = DeadlockHistoryHeader;
    type Row = DeadlockEvent;
    type Completion = bool;
    type Work = crate::SourceReadMetrics;

    async fn observe(&mut self) -> Result<DeadlockHistoryHeader> {
        self.read.observe().await
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.read.session().source_metrics()
    }
    fn query_count(&self) -> u32 {
        self.read.session().queries()
    }
    fn check_lifetime(&self) -> Result<()> {
        self.read.check_lifetime()
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<EventPage> {
        self.read.read_page(stream, cursor).await
    }
    async fn recheck(&mut self) -> Result<bool> {
        self.read.recheck().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.read.close().await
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
    async fn ambiguous_database_clock_cannot_authorize_an_event_read() {
        let io = FakeRead::new(vec![Ok(vec![server()]), Ok(vec![identity()]), Ok(vec![server(), server()])]);
        let mut source =
            fixture(io, &CollectionSubject::Database, FROM, UNTIL, &budget(), "host".into(), 1433).unwrap();
        assert!(source.observe().await.is_err());
        assert_eq!(source.query_count(), 3);
        assert!(source.read_page(TelemetryStream::DeadlockEvents, None).await.is_err());
        assert_eq!(source.query_count(), 3);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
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
        assert_eq!(source.read.session().calls.len(), 6);
        assert_eq!(source.read.session().closed, 0);
        assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(source.read.session().closed, 1);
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
        let error = source.read_page(TelemetryStream::DeadlockEvents, Some("1")).await.err().unwrap();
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
