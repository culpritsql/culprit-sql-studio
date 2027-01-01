//! A read is lost, and its server is asked about it: whom the record names, and what an answer changes.
use crate::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, TelemetryProvider,
    TelemetryRequest, Workspace,
};
use async_trait::async_trait;
use culprit_admission::{SourceAdmission, SourceAdmissionScope};
use culprit_core::{LiveState, telemetry::*};
use culprit_model::{
    AuthKind, ServerInfo,
    error::Result,
    error_detail::CollectionStop,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_native_collector::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    fleet::{FleetBackend, FleetSourceAdmission},
    outbox::Outbox,
};
use culprit_portable_roster::{BuiltinPlan, engine_ids};
use culprit_protocol::{
    CollectionStatus, CollectionSubject, OutboxLimits, SourceShutdown, TelemetryStream,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    lost_read::{
        EndUnknown, EndsAtLimit, ReadCheck, ReadEnd, RecordedSession, RecordedSessions, SessionJournal, StatementLimit,
    },
};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

fn session(name: &str) -> RecordedSession {
    RecordedSession::new(name.into()).unwrap()
}

/// The record of the one read that was lost.
async fn record(root: PathBuf) -> RecordedSessions {
    let id = SourceAdmission::inspect(root.clone()).await.unwrap().observation_id.expect("a read is recorded");
    SourceAdmission::lost_sessions(root, &id).await.unwrap().unwrap().1
}

#[derive(Default)]
struct Server {
    admission: Mutex<PathBuf>,
    answer: Mutex<Option<ReadCheck>>,
    /// The sessions of each question, and what the record said meanwhile.
    asked: Mutex<Vec<(RecordedSessions, RecordedSessions)>>,
}

/// Every read of it opens session 51 and loses its connection.
struct Loses {
    server: Arc<Server>,
    journal: Mutex<Option<Arc<dyn SessionJournal>>>,
    lost: Arc<AtomicBool>,
}

async fn lose<T>(journal: Arc<dyn SessionJournal>, lost: &AtomicBool) -> Result<T> {
    journal.opening().await?;
    journal.opened(Some(session("51"))).await?;
    lost.store(true, Ordering::Release);
    Err(CollectionStop::CancellationUnconfirmed.error())
}

impl Loses {
    fn journal(&self) -> Arc<dyn SessionJournal> {
        self.journal.lock().unwrap().clone().expect("a read has a record before it starts")
    }
}

#[async_trait]
impl TelemetryProvider for Loses {
    fn telemetry_source(&self, _: TelemetryRequest<'_>) -> Result<Box<TelemetrySource>> {
        Ok(Box::new(LostSource { journal: self.journal(), lost: self.lost.clone() }))
    }
    async fn telemetry_intervals(
        &self,
        _: &IntervalDiscoveryRequest,
        _: Option<culprit_read::NativeProfileGuard>,
    ) -> Result<IntervalDiscoveryPage> {
        lose(self.journal(), &self.lost).await
    }
    fn journal_sessions(&self, journal: Arc<dyn SessionJournal>) {
        *self.journal.lock().unwrap() = Some(journal);
    }
    async fn check_lost_read(&self, sessions: &RecordedSessions) -> ReadCheck {
        let root = self.server.admission.lock().unwrap().clone();
        let meanwhile = record(root).await;
        self.server.asked.lock().unwrap().push((sessions.clone(), meanwhile));
        self.server.answer.lock().unwrap().take().expect("a question that the test expects")
    }
}

struct LostSource {
    journal: Arc<dyn SessionJournal>,
    lost: Arc<AtomicBool>,
}

#[async_trait]
impl CaptureSource<BuiltinCaptureFiles> for LostSource {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        lose(self.journal.clone(), &self.lost).await
    }
    fn query_count(&self) -> u32 {
        1
    }
    async fn read_page(&mut self, _: TelemetryStream, _: Option<&str>) -> Result<CollectionRead> {
        unreachable!("the connection is lost")
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        unreachable!("the connection is lost")
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Unconfirmed
    }
}

#[async_trait]
impl crate::ScanSource for Loses {
    fn engine(&self) -> culprit_model::Engine {
        culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        if self.lost.load(Ordering::Acquire) { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
    }
    async fn probe(&self) -> Result<ServerInfo> {
        unreachable!()
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<culprit_core::SnapshotAcquisition> {
        unreachable!()
    }
}

impl ProviderReads for Loses {}

#[async_trait]
impl crate::QuerySession for Loses {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<BuiltinPlan> {
        unreachable!()
    }
    async fn live(&self) -> Result<LiveState> {
        unreachable!()
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        unreachable!()
    }
}

#[async_trait]
impl Provider for Loses {
    fn as_telemetry(&self) -> Option<&dyn TelemetryProvider> {
        Some(self)
    }
}

fn connection(host: &str) -> NewConnection {
    NewConnection {
        name: "fixture".into(),
        input: format!("postgres://reader@{host}.invalid/db").into(),
        auth: Some(AuthKind::NONE),
        ..Default::default()
    }
}

struct Fixture {
    root: tempfile::TempDir,
    workspace: Workspace,
    server: Arc<Server>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let server = Arc::new(Server::default());
        let answers = server.clone();
        let provider = ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(move |_, _| {
                Ok(Box::new(Loses { server: answers.clone(), journal: Mutex::default(), lost: Arc::default() }))
            }),
            ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let workspace = Workspace::open_in(root.path().join("workspace"), roster)
            .with_provider(engine_ids::POSTGRES, provider)
            .unwrap();
        workspace.connections().add(connection("first")).unwrap();
        *server.admission.lock().unwrap() = workspace.collection_admission_path();
        Self { root, workspace, server }
    }

    fn admission(&self) -> FleetSourceAdmission<'static> {
        FleetSourceAdmission {
            start: ReadAdmission::granted(
                CollectionAdmissionWindow::new(tokio::time::Instant::now(), &Default::default()).unwrap(),
            ),
            route_revision: Some(self.workspace.connections().route_revision("fixture").unwrap()),
            investigation: None,
            profile: None,
            definitions: None,
            statements: None,
            when_busy: Default::default(),
        }
    }

    async fn lose_a_discovery(&self) -> String {
        let request = IntervalDiscoveryRequest {
            from: "2026-11-10T06:30:00Z".into(),
            until: "2026-11-10T08:00:00Z".into(),
            cursor: None,
            limit: 2,
            budget: Default::default(),
        };
        assert!(self.workspace.discover("fixture", &request, self.admission()).await.is_err());
        self.lost_read().await
    }

    async fn lose_a_capture(&self) -> String {
        let path = self.root.path().join("outbox");
        let mut outbox = Outbox::create(crate::capture_fixture_roster(), &path, OutboxLimits::default()).unwrap();
        outbox.recover().await.unwrap();
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: Default::default(),
        };
        let running = CancellationToken::new();
        let lost = self.workspace.capture("fixture", request, &mut outbox, &running, self.admission()).await;
        assert!(lost.result.is_ok_and(
            |manifest| manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed)
        ));
        self.lost_read().await
    }

    async fn lost_read(&self) -> String {
        let status = self.workspace.collection_admission_status().await.unwrap();
        status.observation_id.expect("the read was lost")
    }

    async fn ask(&self, id: &str, answer: ReadCheck) -> ReadEnd {
        *self.server.answer.lock().unwrap() = Some(answer);
        self.workspace.ask_about_lost_read(id).await
    }
}

#[tokio::test]
async fn every_lost_read_names_its_sessions_and_only_an_end_clears_its_record() {
    for discovers in [false, true] {
        let fixture = Fixture::new();
        let root = fixture.workspace.collection_admission_path();
        let id = if discovers { fixture.lose_a_discovery().await } else { fixture.lose_a_capture().await };
        let named = |names: &[&str]| RecordedSessions {
            opening: 0,
            known: names.iter().map(|name| session(name)).collect(),
            ..Default::default()
        };
        assert_eq!(record(root.clone()).await, named(&["51"]));

        // The question is lost as well, so its own session has to end too.
        let end = ReadEnd::Unknown(EndUnknown::NoAnswer);
        assert_eq!(fixture.ask(&id, ReadCheck { end, lost: named(&["60"]) }).await, end);
        assert_eq!(record(root.clone()).await, named(&["51", "60"]));
        let running = ReadCheck { end: ReadEnd::Running, lost: RecordedSessions::default() };
        assert_eq!(fixture.ask(&id, running).await, ReadEnd::Running);
        assert_eq!(record(root.clone()).await, named(&["51", "60"]));
        let ended = ReadCheck { end: ReadEnd::Ended, lost: RecordedSessions::default() };
        assert_eq!(fixture.ask(&id, ended).await, ReadEnd::Ended);
        assert!(fixture.workspace.collection_admission_summary().await.unwrap().is_empty());

        let asked = fixture.server.asked.lock().unwrap();
        let sessions = asked.iter().map(|(sessions, _)| sessions.known.len()).collect::<Vec<_>>();
        assert_eq!(sessions, [1, 2, 2]);
        // If the collector dies while it asks, the two connections of the question are part of the record.
        assert!(asked.iter().all(|(sessions, meanwhile)| (sessions.opening, meanwhile.opening) == (0, 2)));
    }
}

/// A login that was answered with this ID, by a server that ends every statement after 20 seconds.
fn limited(id: u64) -> RecordedSession {
    let limit = StatementLimit { session: id, ends: EndsAtLimit::All, statement_ms: 20_000, sending_ms: 0 };
    session(&id.to_string()).with_limit(Some(limit))
}

#[tokio::test]
async fn time_ends_only_a_read_whose_record_says_what_the_wait_was_for() {
    let fixture = Fixture::new();
    let root = fixture.workspace.collection_admission_path();
    let id = fixture.lose_a_discovery().await;
    let unlimited = record(root.clone()).await;
    let confirmed = RecordedSessions { known: vec![limited(51)], ..Default::default() };
    // Nobody confirmed a limit, or the record doesn't say so.
    for sessions in [&unlimited, &confirmed] {
        assert!(!fixture.workspace.end_lost_read(&id, sessions).await);
    }
    let target = SourceAdmission::lost_sessions(root.clone(), &id).await.unwrap().unwrap().0;
    SourceAdmission::set_lost_sessions(root.clone(), &target, &id, &confirmed).await.unwrap();
    let more = RecordedSessions { known: vec![limited(51), limited(52)], ..Default::default() };
    for (id, sessions) in [(&*id, &unlimited), (&*id, &more), ("another", &confirmed)] {
        assert!(!fixture.workspace.end_lost_read(id, sessions).await);
    }
    assert_eq!(fixture.lost_read().await, id);
    assert!(fixture.workspace.end_lost_read(&id, &confirmed).await);
    assert!(fixture.workspace.collection_admission_summary().await.unwrap().is_empty());
}

/// The last three logins to a server have to show that no proxy answers them, whatever the connection is called.
#[tokio::test]
async fn a_question_that_is_lost_keeps_its_limit_only_on_a_way_that_is_known_to_be_direct() {
    let fixture = Fixture::new();
    let root = fixture.workspace.collection_admission_path();
    let id = fixture.lose_a_discovery().await;
    let no_answer = ReadEnd::Unknown(EndUnknown::NoAnswer);
    for (own, limits) in [(60, 0), (61, 0), (62, 1), (63, 2)] {
        let lost = RecordedSessions { known: vec![limited(own)], ..Default::default() };
        assert_eq!(fixture.ask(&id, ReadCheck { end: no_answer, lost }).await, no_answer);
        let known = record(root.clone()).await.known;
        assert_eq!(known.iter().filter(|session| session.limit().is_some()).count(), limits);
    }
    let connections = fixture.workspace.connections();
    let route = connections.saved_route("fixture").unwrap();
    let same = connections.logins_of(&route);
    let mut elsewhere = route.clone();
    elsewhere.stored.port = Some(6432);
    assert!(Arc::ptr_eq(&same, &connections.logins_of(&route)));
    assert!(!Arc::ptr_eq(&same, &connections.logins_of(&elsewhere)), "a pooler may listen on another port");
}

#[tokio::test]
async fn nobody_is_asked_without_a_record_or_through_a_connection_that_has_changed() {
    let fixture = Fixture::new();
    let id = fixture.lose_a_discovery().await;
    let saved = fixture.workspace.store.get("fixture").unwrap().id;
    let file = SourceAdmissionScope::saved(&saved).record_file(&fixture.workspace.collection_admission_path());
    let record = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not-json").unwrap();
    let unrecorded = ReadEnd::Unknown(EndUnknown::Unrecorded);
    assert_eq!(fixture.workspace.ask_about_lost_read(&id).await, unrecorded);
    std::fs::write(&file, record).unwrap();

    fixture.workspace.connections().replace(connection("second")).unwrap();
    assert_eq!(fixture.workspace.ask_about_lost_read(&id).await, ReadEnd::Unknown(EndUnknown::OtherProcess));
    assert!(fixture.server.asked.lock().unwrap().is_empty());
    assert_eq!(fixture.lost_read().await, id);
}

#[tokio::test]
async fn a_read_runs_as_long_as_its_record_is_locked() {
    let fixture = Fixture::new();
    let id = fixture.lose_a_discovery().await;
    let saved = fixture.workspace.store.get("fixture").unwrap().id;
    let record = SourceAdmissionScope::saved(&saved).record_file(&fixture.workspace.collection_admission_path());
    let read = culprit_admission::durable_fs::own_file(&record.with_file_name("owner.lock")).ok().unwrap();
    assert_eq!(fixture.workspace.ask_about_lost_read(&id).await, ReadEnd::Running);
    drop(read);
    let ended = ReadCheck { end: ReadEnd::Ended, lost: RecordedSessions::default() };
    assert_eq!(fixture.ask(&id, ended).await, ReadEnd::Ended);
}
