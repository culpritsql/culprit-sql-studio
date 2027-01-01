//! Manage the original connection, budget and work counters of a retained-event read.
use crate::{
    ActivityApproval,
    conn::Pool,
    read::{NativeRead, ReadSession, steps::Steps},
};
use async_trait::async_trait;
#[cfg(test)]
use culprit_model::SharedResourceKind;
use culprit_model::{
    Result,
    error::{ReadStep, StoppedRead},
};
use culprit_mssql_knowledge::capture_recipes::CaptureRead;
#[cfg(test)]
use culprit_mssql_knowledge::database_identity::azure::AzureDatabase;
use culprit_mssql_knowledge::deadlock_history::{
    DeadlockHistoryHeader,
    reads::{
        capture::{EventRead, EventRequest},
        database::DatabaseDeadlocks,
        system_health::SystemHealthDeadlocks,
    },
};
use culprit_mssql_knowledge::reads::DeclaredRecipe;
use culprit_protocol::{
    CollectionBudget, CollectionReadFields, CollectionSubject, DeadlockEvent, SourceShutdown, TelemetryStream,
};
#[cfg(test)]
use culprit_protocol::{CollectionStop, CollectionTarget, SourcePartition};
use culprit_read::NativeHistoryCapture;
use std::sync::Arc;
type EventPage = CollectionReadFields<DeadlockEvent, String>;

pub fn shared_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(SystemHealthDeadlocks::RECIPE.limit, requested)
}
pub fn database_budget(requested: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bind(DatabaseDeadlocks::RECIPE.limit, requested)
}
pub struct DeadlockSelection(EventRequest);
impl DeadlockSelection {
    pub fn new(
        subject: &CollectionSubject,
        from: &str,
        until: &str,
        after: Option<&str>,
        budget: &CollectionBudget,
        profiled: bool,
    ) -> Result<Self> {
        budget.validate()?;
        let bounded = if matches!(subject, CollectionSubject::Database) {
            database_budget(budget)
        } else {
            shared_budget(budget)
        };
        let bounded = crate::capture_budgets::approved(profiled, budget, bounded)?;
        EventRequest::new(subject, from, until, after, bounded).map(Self)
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
    read: &CaptureRead,
    selection: DeadlockSelection,
    host: String,
    port: u16,
    approval: Option<ActivityApproval>,
    record_size: fn(&DeadlockEvent) -> Result<usize>,
) -> Result<DeadlockCapture> {
    let mut io = ReadSession::collection(pool, selection.0.budget().clone())?.answering(read);
    if let Some(approval) = &approval {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(Box::new(EventReader::new(io, selection, host, port, approval, record_size)))
}

struct EventReader<R> {
    read: EventRead<R>,
    steps: Steps,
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
            steps: Steps::default(),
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
        self.steps.begin(ReadStep::Describe);
        let header = self.read.observe().await;
        self.steps.settled(header)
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
        self.steps.begin(ReadStep::Page);
        let page = self.read.read_page(stream, cursor).await;
        self.steps.settled_page(page)
    }
    async fn recheck(&mut self) -> Result<bool> {
        self.steps.begin(ReadStep::Recheck);
        let verified = self.read.recheck().await;
        self.steps.settled(verified)
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.steps.stopped_in_streams(self.read.session().session_end()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.steps.stop();
        self.read.close().await
    }
}
#[cfg(test)]
fn record_size(event: &DeadlockEvent) -> Result<usize> {
    serde_json::to_vec(event).map(|bytes| bytes.len()).map_err(|_| crate::read::invalid_data())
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
    let selection = DeadlockSelection::new(subject, from, until, None, budget, approval.is_some())?;
    Ok(EventReader::new(io, selection, host, port, approval, record_size))
}

/// Go on from the position that an earlier answer named.
#[cfg(test)]
fn fixture_after<R: NativeRead>(
    io: R,
    subject: &CollectionSubject,
    from: &str,
    until: &str,
    after: Option<&str>,
    budget: &CollectionBudget,
) -> Result<EventReader<R>> {
    let selection = DeadlockSelection::new(subject, from, until, after, budget, false)?;
    Ok(EventReader::new(io, selection, "unused".into(), 1433, None, record_size))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::resources::test_support::{FakeRead, replace};

    use crate::value::{Rec, Val};

    use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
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
        culprit_mssql_knowledge::deadlock_history::reads::database::fixture::event(offset)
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
        use culprit_mssql_knowledge::deadlock_history::reads::database::fixture::target;
        ring_replies(target(&events), vec![target(&verified)])
    }

    fn ring_replies(first: Rec, verified: Vec<Rec>) -> FakeRead {
        FakeRead::new(ring_script(first, verified))
    }
    fn ring_script(first: Rec, verified: Vec<Rec>) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
        use culprit_mssql_knowledge::deadlock_history::reads::database::fixture::configuration;
        vec![
            Ok(vec![server()]),
            Ok(vec![identity()]),
            Ok(vec![server()]),
            Ok(vec![configuration()]),
            Ok(vec![pressure()]),
            Ok(vec![first]),
            Ok(vec![identity()]),
            Ok(vec![pressure()]),
            Ok(verified),
        ]
    }
    /// While a server is too busy, one deadlock poll a minute asks whether that is over. The same goes for a database whose
    /// log is full.
    #[tokio::test]
    async fn a_busy_server_answers_five_short_questions_and_none_about_deadlocks() {
        use culprit_model::MeasurementScope::{Database, Server};
        for (scope, metric) in [(Server, "avg_instance_cpu_percent"), (Database, "avg_log_write_percent")] {
            let mut replies = ring_script(server(), vec![]);
            replies.truncate(4);
            replies.push(Ok(vec![replace(&pressure(), &[(metric, Val::Float(90.0))])]));
            let subject = CollectionSubject::Database;
            let mut source =
                fixture(FakeRead::new(replies), &subject, FROM, UNTIL, &budget(), "host".into(), 1433).unwrap();
            source.observe().await.unwrap();
            let refused = source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap_err();
            assert_eq!(CollectionStop::from_error(&refused), CollectionStop::Pressure);
            let reading = refused.diagnostic().unwrap().pressure.as_ref().unwrap();
            assert_eq!((reading.scope, reading.metric.as_deref(), reading.value), (scope, Some(metric), Some(90.0)));
            assert_eq!(source.read.session().measured_loads.passed, []);
            let calls = &source.read.session().calls;
            assert_eq!(calls.len(), 5);
            // One row each. The ring with the events is another statement.
            for call in calls {
                assert!(call.limit <= 2 && !call.sql.contains("target_data"), "{} rows of {}", call.limit, call.sql);
            }
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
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
        assert!(!encoded.contains("private-deadlock-canary"), "a value from a deadlock's statement left: {encoded}");
        for name in ["private-host", "private-user"] {
            assert!(encoded.contains(name), "{name} names a session in the deadlock: {encoded}");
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
        let calls = &source.read.session().calls;
        assert_eq!(calls.len(), 9);
        assert_eq!(calls.iter().filter(|call| call.sql.contains("sys.database_event_session_fields")).count(), 1);
        assert_eq!(calls[5].parameters, calls[8].parameters, "verify against the original native session");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    #[tokio::test]
    async fn database_target_disappearance_or_counter_reset_rejects_an_unchanged_selected_event() {
        use culprit_mssql_knowledge::deadlock_history::reads::database::fixture::ring;
        let initial = ring(&[event(2)], 3, 1);
        for verified in [
            vec![],
            vec![ring(&[event(2)], 2, 1)],
            vec![ring(&[event(2)], 3, 0)],
            vec![replace(&initial, &[("execution_count", Val::Int(1))])],
        ] {
            let mut source = fixture(
                ring_replies(initial.clone(), verified),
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
            let whole_window = Some("2020-01-01T06:01:00+00:00");
            assert_eq!(
                header.history.retained_from.as_deref(),
                whole_window,
                "nobody knows when the session dropped one"
            );
            let EventPage::Page { records, .. } =
                source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
            else {
                panic!("expected initial evidence")
            };
            assert_eq!(records.len(), 1);
            assert!(!source.recheck().await.unwrap());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }

    #[tokio::test]
    async fn new_native_drops_retry_unchanged_positions_without_skipping_retained_graphs() {
        use culprit_mssql_knowledge::deadlock_history::reads::database::fixture::ring;
        let initial = ring(&[event(2)], 3, 1);
        for changed in [
            ring(&[event(2)], 3, 2),
            replace(&initial, &[("dropped_event_count", Val::Int(1))]),
            replace(&initial, &[("dropped_buffer_count", Val::Int(1))]),
        ] {
            let mut source = fixture(
                ring_replies(initial.clone(), vec![changed]),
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
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }

    #[tokio::test]
    async fn old_drop_totals_and_newer_out_of_window_events_preserve_usable_recent_graphs() {
        use culprit_mssql_knowledge::deadlock_history::reads::database::fixture::ring;
        let initial = ring(&[event(2)], 3, 1);
        let later = event(3).replace("06:00:30.1533333Z", "06:01:00Z");
        let verified = ring(&[event(2), later], 4, 1);
        let mut source = fixture(
            ring_replies(initial, vec![verified]),
            &CollectionSubject::Database,
            FROM,
            UNTIL,
            &budget(),
            "host".into(),
            1433,
        )
        .unwrap();
        let header = source.observe().await.unwrap();
        assert!(!header.history.history_complete && header.history.unavailable_error.is_none());
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
        else {
            panic!("expected retained graph")
        };
        assert_eq!(records[0].file_offset, "2");
        assert!(next_cursor.is_none());
        assert!(source.recheck().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    #[tokio::test]
    async fn database_bursts_can_fill_the_ring_without_exceeding_the_page_limit() {
        let budget = database_budget(&CollectionBudget::default());
        assert_eq!(budget.page_rows, 50);
        assert_eq!(budget.max_snapshot_rows, 256);
        for count in [61, 256] {
            let events = (1..=count).map(event).collect::<Vec<_>>();
            let mut source = fixture(
                replies(events.clone(), events),
                &CollectionSubject::Database,
                FROM,
                UNTIL,
                &budget,
                "host".into(),
                1433,
            )
            .unwrap();
            assert!(!source.observe().await.unwrap().history.history_complete);
            let mut cursor: Option<String> = None;
            let mut observed = 0;
            loop {
                let EventPage::Page { records, next_cursor } =
                    source.read_page(TelemetryStream::DeadlockEvents, cursor.as_deref()).await.unwrap()
                else {
                    panic!("expected event page")
                };
                assert!((1..=budget.page_rows as usize).contains(&records.len()));
                observed += records.len();
                if next_cursor.is_none() {
                    break;
                }
                cursor = next_cursor;
            }
            assert_eq!(observed, count as usize);
            assert!(source.recheck().await.unwrap());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }

    /// It is 06:02 on the server. Somebody can ask up to this moment. A collector whose clock is ahead asks for a time that is
    /// still to come there, even if it's only by a few milliseconds, and one whose clock is behind goes on from the place of
    /// its last read.
    #[tokio::test]
    async fn a_server_with_another_clock_gives_its_deadlocks_at_once() {
        for (from, until, after, covered) in [
            (
                "2020-01-01T06:01:00Z",
                "2020-01-01T06:02:00Z",
                None,
                ("2020-01-01T06:01:00+00:00", "2020-01-01T06:02:00+00:00"),
            ),
            (
                "2020-01-01T06:01:00Z",
                "2020-01-01T06:02:00.005Z",
                None,
                ("2020-01-01T06:01:00+00:00", "2020-01-01T06:01:50+00:00"),
            ),
            (
                "2020-01-01T06:01:11Z",
                "2020-01-01T06:02:11Z",
                None,
                ("2020-01-01T06:01:11+00:00", "2020-01-01T06:01:50+00:00"),
            ),
            (
                "2020-01-01T06:50:00Z",
                "2020-01-01T07:00:00Z",
                None,
                ("2020-01-01T05:51:50+00:00", "2020-01-01T06:01:50+00:00"),
            ),
            (
                "2020-01-01T05:20:00Z",
                "2020-01-01T05:21:00Z",
                Some("{}"),
                ("2020-01-01T05:20:00+00:00", "2020-01-01T06:01:50+00:00"),
            ),
        ] {
            let late = event(1).replace("06:00:30.1533333Z", "06:01:40Z");
            let io = replies(vec![late.clone()], vec![late]);
            let mut source = fixture_after(io, &CollectionSubject::Database, from, until, after, &budget()).unwrap();
            let history = source.observe().await.unwrap().history;
            assert!(history.is_valid(), "until {until}");
            assert_eq!((history.from.as_str(), history.until.as_str()), covered);
            let EventPage::Page { records, .. } =
                source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
            else {
                panic!("a page")
            };
            let [record] = records.as_slice() else { panic!("the deadlock of 06:01:40") };
            assert!(history.accepts(&record.at));
            assert!(source.recheck().await.unwrap());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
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
        let history = source.observe().await.unwrap().history;
        // Both happened in the same moment. No window can tell them apart, so the next one begins behind both.
        let behind_both = Some("2020-01-01T06:00:30.153333400+00:00");
        assert_eq!((history.retained_from.as_deref(), history.read_until.as_deref()), (behind_both, behind_both));
        assert!(!history.history_complete);
        let EventPage::Page { records, next_cursor } =
            source.read_page(TelemetryStream::DeadlockEvents, None).await.unwrap()
        else {
            panic!("the first one has room")
        };
        assert_eq!((records.len(), next_cursor), (1, None));
    }

    #[tokio::test]
    async fn cancelling_a_target_read_retains_the_native_owner_until_explicit_close() {
        let mut io = replies(vec![event(1)], vec![]).pause_on_query(6);
        io.shutdown = SourceShutdown::Unconfirmed;
        let mut source =
            fixture(io, &CollectionSubject::Database, FROM, UNTIL, &budget(), "host".into(), 1433).unwrap();
        assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.observe()).await.is_err());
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
        let database = AzureDatabase::read(&mut original, "host", 1433).await.unwrap().database().clone();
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
pub(super) mod shared_tests;
