//! One wrong saved connection costs only its own reads. The host here has saved connections that are wrong in each
//! place where a start asks for them.

use super::{
    file_feeds::fixture::{Fixture, Workers},
    monitoring::{Enrollment, Known},
    sources::bind,
    *,
};
use crate::collector::analytical::test_support::CurrentRoute;
use crate::collector::{
    capture::{CollectionAdmissionWindow, ReadAdmission},
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetJournal, FleetMetadataFailure, FleetMetadataResult,
        FleetSourceAdmission, UnsettledReads, saved_inventory,
    },
    outbox::{CompletedCaptureBudget, IssuedQualification, OutboxDelivery, UnsettledCapture},
    synthesis::Synthesizer,
};
use culprit_auth::{
    BearerTokenProvider, CredentialProfileRegistry, CredentialResolver, DatabaseTokenProvider, PasswordCredential,
};
use culprit_evidence::delivery::object_store::provider::RecoveryProvider;
use culprit_model::{
    AuthKind, ComponentVersion, EngineId, Error, ErrorCode, Roster, error_detail::CollectionStop, i18n::Message,
    message, plan::digest,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MonitoringGapReason, SourceWorkState,
    collector_fleet::{ActivityPolicy, IntervalDiscoveryPage, IntervalDiscoveryRequest, MonitoringPolicy},
    lost_read::{EndUnknown, ReadEnd},
};
use std::{collections::BTreeMap, sync::Mutex};

const EXAMPLE: &str = include_str!("../../../../deploy/collector/config.example.json");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrong {
    SignIn,
    Validation,
    Declaration,
    Engine,
}

#[derive(Default)]
struct Host {
    wrong: BTreeMap<&'static str, Wrong>,
    only_in_its_log: Option<fn() -> Message>,
    /// The connections whose reads reached this host.
    read: Mutex<Vec<String>>,
}
impl Host {
    fn with(wrong: impl IntoIterator<Item = (&'static str, Wrong)>) -> Self {
        Self { wrong: wrong.into_iter().collect(), ..Self::default() }
    }
    fn check(&self, connection: &str, place: Wrong) -> Result<()> {
        match self.wrong.get(connection) {
            Some(wrong) if *wrong == place => Err(Error::invalid(format!("{connection} is wrong"))),
            _ => Ok(()),
        }
    }
    fn reads(&self) -> Vec<String> {
        self.read.lock().unwrap().clone()
    }
}

/// The reads that MySQL's default schedule repeats.
fn catalog() -> Vec<RecipeDescriptor> {
    let component = ComponentVersion::package("culprit-mysql", "1.0.0", None);
    let baseline = culprit_mysql_knowledge::reads::DECLARED.iter();
    baseline
        .filter(|read| read.is_profiled_baseline())
        .map(|read| {
            let selector = RecipeSelector::Collection(read.kind.collection());
            read.descriptor(|_| selector, &component, |read| Ok(digest(read.id.as_bytes())))
        })
        .collect()
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Host {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn validate_target(&self, connection: &str) -> Result<()> {
        self.check(connection, Wrong::Validation)
    }
    fn telemetry_recipes(&self, _: &str) -> Result<Vec<RecipeDescriptor>> {
        Ok(catalog())
    }
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        Ok(Some(digest(connection.as_bytes())))
    }
    fn qualification_component(&self, _: &str) -> Result<Option<ComponentVersion>> {
        Ok(Some(ComponentVersion::package("culprit-mysql", "1.0.0", None)))
    }
    async fn discover(
        &self,
        connection: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        self.read.lock().unwrap().push(connection.into());
        Err(FleetMetadataFailure::quiescent(CollectionStop::SourceUnavailable.error()))
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads { reads: vec![], unreadable: vec![] })
    }
    async fn check_lost_read(&self, _: &str) -> ReadEnd {
        ReadEnd::Unknown(EndUnknown::NoAnswer)
    }
    async fn end_lost_read(&self, _: &str, _: &culprit_protocol::lost_read::RecordedSessions) -> bool {
        false
    }
    async fn capture(
        &self,
        connection: &str,
        _: CollectionRequest,
        _: &mut Outbox,
        _: &CancellationToken,
        _: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        self.read.lock().unwrap().push(connection.into());
        FleetCaptureOutcome {
            result: Err(CollectionStop::SourceUnavailable.error()),
            diagnostic: None,
            source_work: SourceWorkState::Quiescent,
            attempt: None,
        }
    }
}

#[derive(Clone)]
struct NoProvider;
impl SourceProvider for NoProvider {
    fn engine(&self) -> &EngineId {
        unreachable!("no provider is installed")
    }
}

struct Declared {
    recipes: Vec<RecipeDescriptor>,
    revision: String,
    only_in_its_log: Option<fn() -> Message>,
}
impl EnrollableSource for Declared {
    fn revision(&self) -> Option<&str> {
        Some(&self.revision)
    }
    fn recipes(&self) -> &[RecipeDescriptor] {
        &self.recipes
    }
    fn supports_profile(&self, selector: &RecipeSelector) -> bool {
        self.recipes.iter().any(|recipe| recipe.selector == *selector)
    }
    fn verify_builtin_safety(&self, _: &BuiltinRecipeSafety) -> Result<bool> {
        Ok(true)
    }
    fn approval(&self, _: &RecipeCostReceipt) -> Result<Option<IssuedQualification>> {
        Ok(None)
    }
    fn only_in_its_log(&self) -> Option<Message> {
        self.only_in_its_log.map(|says| says())
    }
}

impl SourceHost for Host {
    type Provider = NoProvider;
    type Selected<'a> = &'a str;
    type Publication = CurrentRoute;
    type Workers = Workers;

    fn open(_: &Path, _: Arc<Roster>, _: Vec<(EngineId, NoProvider)>) -> Self {
        Self::default()
    }
    fn credential_profiles() -> CredentialProfileRegistry {
        unreachable!("the tests bring their own credentials")
    }
    fn recovery_providers() -> Vec<Arc<dyn RecoveryProvider>> {
        vec![]
    }
    fn roster(&self) -> &Arc<Roster> {
        unreachable!("nothing is archived")
    }
    fn synthesizer(&self) -> Result<Arc<dyn Synthesizer>> {
        unreachable!("nothing is analyzed")
    }
    fn require_saved(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn checked_auth(&self, connection: &str) -> Result<AuthKind> {
        self.check(connection, Wrong::SignIn).map(|()| AuthKind::NONE)
    }
    fn bind_tokens(&mut self, _: &str, _: Arc<dyn DatabaseTokenProvider>) -> Result<()> {
        unreachable!("no connection signs in with a token")
    }
    fn select<'a>(&'a self, connection: &'a str) -> Result<&'a str> {
        self.check(connection, Wrong::Declaration).map(|()| connection)
    }
    fn declared(&self, connection: &str) -> Result<Box<dyn EnrollableSource + '_>> {
        self.enrollable(&connection)
    }
    fn enrollable(&self, connection: &&str) -> Result<Box<dyn EnrollableSource + '_>> {
        self.check(connection, Wrong::Declaration)?;
        let (revision, only_in_its_log) = (digest(connection.as_bytes()), self.only_in_its_log);
        Ok(Box::new(Declared { recipes: catalog(), revision, only_in_its_log }))
    }
    fn saved_source(&self, connection: &&str) -> Result<SavedSource> {
        self.check(connection, Wrong::Declaration)?;
        let other = self.wrong.get(connection) == Some(&Wrong::Engine);
        Ok(SavedSource {
            id: (*connection).into(),
            generation: crate::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION.into(),
            engine: if other { engine_ids::MYSQL } else { engine_ids::POSTGRES },
            revision: digest(connection.as_bytes()),
        })
    }
    fn publication(&self, _: &str, _: &SavedSource) -> Result<CurrentRoute> {
        Ok(CurrentRoute)
    }
    fn workers(&self) -> &Workers {
        &Workers
    }
    async fn restore_approvals(
        &self,
        _: &OutboxDelivery,
        _: CompletedCaptureBudget,
        _: &CancellationToken,
    ) -> Result<()> {
        Ok(())
    }
}

struct NoCredentials;
impl CredentialResolver for NoCredentials {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        unreachable!("no connection signs in with a token")
    }
    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        unreachable!("no connection signs in with a token")
    }
    fn validate_password(&self, _: &str) -> Result<()> {
        Ok(())
    }
    fn password(&self, _: &str) -> Result<PasswordCredential> {
        unreachable!("no password is needed")
    }
}

fn target(name: &str) -> FleetTarget {
    FleetTarget {
        id: format!("{name}-target"),
        connection: name.into(),
        subject: CollectionSubject::Database,
        shard: "alpha".into(),
        admission_group: "server".into(),
        schedules: vec![],
    }
}

/// These databases share one server. The collector chooses what it reads there.
fn standard(names: &[&str]) -> CollectorConfig {
    let mut config: CollectorConfig = serde_json::from_str(EXAMPLE).unwrap();
    // The example's folders are those of the container, which aren't absolute on Windows.
    let folder = std::env::temp_dir().join("culprit");
    (config.workspace, config.state) = (folder.join("workspace"), folder.join("state"));
    config.shard = "alpha".into();
    config.inventory.targets = names.iter().map(|name| target(name)).collect();
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::default();
    config
}

/// The same databases with one poll each that somebody wrote down.
fn explicit(names: &[&str]) -> CollectorConfig {
    let mut config = standard(names);
    config.monitoring = MonitoringPolicy::Explicit;
    for target in &mut config.inventory.targets {
        target.schedules = vec![FleetSchedule {
            id: "activity".into(),
            every_seconds: 900,
            jitter_seconds: 0,
            collection: ScheduledCollection::Activity { policy: ActivityPolicy::default() },
            budget: CollectionBudget::default(),
        }];
    }
    config
}

/// What a start does before it opens the fleet's journal.
fn start(host: &mut Host, config: &CollectorConfig, saved: Option<FleetInventory>) -> Result<Enrollment> {
    let unusable = bind(host, config, &NoCredentials);
    Enrollment::resolve_knowing(host, config, Known { unusable, saved })
}

/// What is said about each target of which nothing is read.
fn unusable(enrollment: &Enrollment) -> Vec<(&str, &str)> {
    let gaps = enrollment.summary.gaps.iter();
    gaps.filter(|gap| gap.reason == MonitoringGapReason::ConnectionUnusable)
        .map(|gap| (gap.target.as_str(), gap.cause.as_deref().unwrap()))
        .collect()
}

/// The form that the fleet's journal compares.
fn saved(enrollment: &Enrollment) -> serde_json::Value {
    serde_json::to_value(enrollment.inventory.as_ref().unwrap()).unwrap()
}

fn targets(enrollment: &Enrollment) -> Vec<&str> {
    let Some(inventory) = &enrollment.inventory else { return vec![] };
    inventory.targets.iter().map(|target| target.id.as_str()).collect()
}

fn admission() -> FleetSourceAdmission<'static> {
    FleetSourceAdmission {
        start: ReadAdmission::granted(
            CollectionAdmissionWindow::new(tokio::time::Instant::now(), &CollectionBudget::default()).unwrap(),
        ),
        route_revision: None,
        investigation: None,
        profile: None,
        definitions: None,
        statements: None,
        when_busy: Default::default(),
    }
}

#[test]
fn a_wrong_connection_is_named_and_the_others_start() {
    for wrong in [Wrong::SignIn, Wrong::Validation, Wrong::Declaration] {
        let enrollment = start(&mut Host::with([("b", wrong)]), &standard(&["a", "b", "c"]), None).unwrap();
        assert_eq!(unusable(&enrollment), [("b-target", "b is wrong")]);
        assert_eq!(targets(&enrollment), ["a-target", "c-target"]);
        assert!(enrollment.summary.gaps.iter().all(|gap| gap.target != "b-target" || gap.recipe_id.is_none()));
        assert_eq!(enrollment.summary.assigned_targets, 3);
    }
    // Another shard's connection is not looked at.
    let mut config = standard(&["a", "b"]);
    config.inventory.targets[1].shard = "beta".into();
    config.inventory.targets[1].admission_group = "another-server".into();
    let enrollment = start(&mut Host::with([("b", Wrong::SignIn)]), &config, None).unwrap();
    assert_eq!((unusable(&enrollment), targets(&enrollment)), (vec![], vec!["a-target"]));
}

#[test]
fn a_start_without_any_usable_connection_says_what_is_wrong() {
    let mut host = Host::with([("a", Wrong::Validation), ("b", Wrong::Declaration)]);
    for config in [standard(&["a", "b"]), explicit(&["a"])] {
        let error = start(&mut host, &config, None).err().expect("nothing can be read");
        assert_eq!((error.code, error.message.as_str()), (ErrorCode::InvalidInput, "a is wrong"));
    }
}

#[test]
fn a_connection_that_breaks_between_two_starts_changes_nothing_for_the_others() {
    let config = standard(&["a", "b", "c"]);
    let healthy = start(&mut Host::default(), &config, None).unwrap();
    assert_eq!(targets(&healthy), ["a-target", "b-target", "c-target"]);

    let broken = start(&mut Host::with([("b", Wrong::Validation)]), &config, healthy.inventory.clone()).unwrap();
    assert_eq!(saved(&broken), saved(&healthy));
    assert_eq!(unusable(&broken), [("b-target", "b is wrong")]);

    let corrected = start(&mut Host::default(), &config, healthy.inventory.clone()).unwrap();
    assert_eq!(saved(&corrected), saved(&healthy));
    assert!(unusable(&corrected).is_empty());
}

/// The others have more of the server's time then, so they are read more often again. The saved state takes both.
#[tokio::test]
async fn a_dead_database_can_be_taken_out_of_the_list() {
    let names = (0..20).map(|number| format!("db{number:02}")).collect::<Vec<_>>();
    let names = names.iter().map(String::as_str).collect::<Vec<_>>();
    let periods = |enrollment: &Enrollment| {
        let reads = enrollment.summary.automatic.iter();
        let periods = reads.map(|read| ((read.target.clone(), read.recipe_id.clone()), read.every_seconds));
        periods.collect::<BTreeMap<_, _>>()
    };
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("fleet");
    let before = start(&mut Host::default(), &standard(&names), None).unwrap();
    drop(FleetJournal::open(&state, before.inventory.as_ref().unwrap(), "alpha").await.unwrap());

    let dead = saved_inventory(&state, "alpha").unwrap();
    let after = start(&mut Host::default(), &standard(&names[1..]), dead).unwrap();
    // Some reads come once an hour or every six hours, however many databases there are.
    let (every, had) = (periods(&after), periods(&before));
    assert!(every.iter().all(|(read, every)| *every <= had[read]), "{every:?} and {had:?}");
    assert!(every.iter().any(|(read, every)| *every < had[read]), "{every:?} and {had:?}");
    let journal = FleetJournal::open(&state, after.inventory.as_ref().unwrap(), "alpha").await.unwrap();
    let left = journal.left_connections().await.unwrap();
    assert_eq!(left, BTreeMap::from([("db00".into(), "server".into())]));
}

#[test]
fn an_explicit_schedule_of_a_wrong_connection_stays_and_is_not_repeated() {
    let config = explicit(&["a", "b"]);
    let enrollment = start(&mut Host::with([("b", Wrong::SignIn)]), &config, None).unwrap();
    assert_eq!(saved(&enrollment), serde_json::to_value(&config.inventory).unwrap());
    assert_eq!(unusable(&enrollment), [("b-target", "b is wrong")]);

    // With both kinds of schedules, only the ones that the collector chose come from what it saved.
    let mut both = explicit(&["a", "b"]);
    both.monitoring = MonitoringPolicy::default();
    let healthy = start(&mut Host::default(), &both, None).unwrap();
    assert!(healthy.inventory.as_ref().unwrap().targets[1].schedules.len() > 1);
    let enrollment = start(&mut Host::with([("b", Wrong::SignIn)]), &both, healthy.inventory.clone()).unwrap();
    assert_eq!(saved(&enrollment), saved(&healthy));
}

#[tokio::test]
async fn no_server_is_asked_over_a_wrong_connection() {
    let mut host = Host::with([("b", Wrong::Validation)]);
    let enrollment = start(&mut host, &standard(&["a", "b"]), None).unwrap();
    let backend = enrollment.backend(&host);
    // The fleet would refuse to start with it, and the start has already said what is wrong.
    backend.validate_target("b").unwrap();
    assert_eq!(backend.telemetry_recipes("b").unwrap(), vec![]);
    assert_eq!(backend.route_revision("b").unwrap(), None);
    assert_eq!(backend.qualification_component("b").unwrap(), None);
    assert_eq!(backend.telemetry_recipes("a").unwrap(), catalog());
    assert!(backend.route_revision("a").unwrap().is_some() && backend.qualification_component("a").unwrap().is_some());

    let root = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &root.path().join("outbox"),
        culprit_protocol::OutboxLimits::default(),
    )
    .unwrap();
    outbox.recover().await.unwrap();
    let cancellation = CancellationToken::new();
    let hour = IntervalDiscoveryRequest {
        from: "2026-11-10T10:00:00Z".into(),
        until: "2026-11-10T11:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    for (connection, code, work) in [
        ("b", ErrorCode::InvalidInput, SourceWorkState::NotStarted),
        ("a", CollectionStop::SourceUnavailable.error().code, SourceWorkState::Quiescent),
    ] {
        let request = Fixture::new().request.clone();
        let outcome = backend.capture(connection, request, &mut outbox, &cancellation, admission()).await;
        assert_eq!((outcome.result.unwrap_err().code, outcome.source_work), (code, work));
        let failure = backend.discover(connection, &hour, admission()).await.unwrap_err();
        assert_eq!((failure.error.code, failure.source_work), (code, Some(work)));
    }
    assert_eq!(host.reads(), ["a", "a"]);
}

/// Two databases of one server. The second connection only reads the log of it.
fn with_a_log_feed() -> CollectorConfig {
    let fixture = Fixture::new();
    let mut config = explicit(&["a", "b"]);
    config.inventory.targets[1].subject = fixture.request.subject.clone();
    config.inventory.targets[1].schedules[0].collection =
        ScheduledCollection::Snapshot { dataset: SnapshotDataset::NativeFailures };
    config.file_feeds = vec![file_feeds::FileFeedConfig { target: "b-target".into(), ..fixture.feed.config.clone() }];
    config
}

/// Some troubles are only in the log of a server, and only a person can say where its files are.
#[test]
fn a_server_whose_log_nobody_named_is_told_once() {
    // Any sentence will do here.
    let says: fn() -> Message = || message!("engine.registry.duplicate_provider");
    let told = |config: &CollectorConfig, only_in_its_log| {
        let mut host = Host { only_in_its_log, ..Host::with([("wrong", Wrong::Declaration)]) };
        let gaps = start(&mut host, config, None).unwrap().summary.gaps;
        let unread = gaps.into_iter().filter(|gap| gap.reason == MonitoringGapReason::LogNotRead);
        unread.map(|gap| (gap.target, gap.cause.unwrap())).collect::<Vec<_>>()
    };
    let said = |target: &str| (format!("{target}-target"), says().render());
    for mut config in [standard(&["wrong", "a", "b"]), explicit(&["wrong", "a", "b"])] {
        assert_eq!(told(&config, Some(says)), [said("a")], "both databases are on one server");
        assert_eq!(told(&config, None), [], "an engine whose reads show everything");
        config.inventory.targets[2].admission_group = "another server".into();
        assert_eq!(told(&config, Some(says)), [said("a"), said("b")]);
        config.inventory.targets[2].shard = "another collector".into();
        assert_eq!(told(&config, Some(says)), [said("a")]);
    }
    let mut config = with_a_log_feed();
    assert_eq!(told(&config, Some(says)), [], "the other connection reads the log of this server");
    config.inventory.targets[1].admission_group = "another server".into();
    assert_eq!(told(&config, Some(says)), [said("a")]);
}

/// The log of a server is the same through every connection, so each failure would be there twice.
#[test]
fn a_server_has_one_read_of_its_log_whoever_scheduled_it() {
    let mut config = standard(&["a", "b"]);
    let with_file = with_a_log_feed();
    config.file_feeds = with_file.file_feeds.clone();
    config.inventory.targets[1] = with_file.inventory.targets[1].clone();
    // The first connection leads to the same server, and nobody has written down what to read there.
    config.inventory.targets[0].subject = config.inventory.targets[1].subject.clone();
    let of_the_log = |config: &CollectorConfig| {
        let enrollment = start(&mut Host::default(), config, None).unwrap();
        assert!(enrollment.summary.automatic.iter().any(|read| read.target == "a-target"), "it has its other reads");
        assert_eq!(enrollment.summary.gaps.iter().filter(|gap| gap.target == "a-target").count(), 0);
        let inventory = enrollment.inventory.unwrap();
        file_feeds::with_their_log(&inventory.targets).map(|target| target.id.clone()).collect::<Vec<_>>()
    };
    assert_eq!(of_the_log(&config), ["b-target"]);
    // It reads the log itself once nobody else does, and then nobody has to be told that the log isn't read.
    config.file_feeds.clear();
    config.inventory.targets[1].schedules.clear();
    config.inventory.targets[1].subject = CollectionSubject::Database;
    assert_eq!(of_the_log(&config), ["a-target"]);
    let says: fn() -> Message = || message!("engine.registry.duplicate_provider");
    let mut host = Host { only_in_its_log: Some(says), ..Host::default() };
    let gaps = start(&mut host, &config, None).unwrap().summary.gaps;
    assert!(gaps.iter().all(|gap| gap.reason != MonitoringGapReason::LogNotRead), "{gaps:?}");
}

#[test]
fn a_log_feed_whose_connection_is_wrong_is_set_aside() {
    let config = with_a_log_feed();
    let causes = [
        // A host refuses a connection here if it can't work with the engine.
        (Wrong::SignIn, "b is wrong"),
        (Wrong::Declaration, "b is wrong"),
        (Wrong::Engine, "The log files are from postgres, but this saved connection leads to mysql."),
    ];
    for (wrong, cause) in causes {
        let enrollment = start(&mut Host::with([("b", wrong)]), &config, None).unwrap();
        assert_eq!(unusable(&enrollment), [("b-target", cause)]);
        assert!(!enrollment.file_feeds.file_only("b"));
    }
    let enrollment = start(&mut Host::default(), &config, None).unwrap();
    assert!(unusable(&enrollment).is_empty());
    assert!(enrollment.file_feeds.file_only("b"));
}
