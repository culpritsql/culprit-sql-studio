use super::{
    admission::AdmittedBackend,
    admission_state::state_failed,
    schedule::{Job, Work},
    *,
};
use chrono::Timelike;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_model::DatabaseIdentity;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    error::SourceRefusal,
    error_detail::{CollectionStop, OutboxProblem},
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::{SourceContinuity, TelemetryInterval},
};
use culprit_protocol::lost_read::{EndUnknown, ReadEnd, RecordedSessions};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, EXPORT_FORMAT_VERSION,
    FleetCollectionEvent, OutboxLimits, QueryHistoryDescription, ReferenceCoverage, SampleHistoryDescription,
    SourcePartition, SourceWorkState,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
    query_definitions::seen::SeenStatement,
    recipes::WhenBusy,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub(super) struct Backend {
    pub(super) requests: Mutex<Vec<CollectionRequest>>,
    pub(super) discoveries: Mutex<u32>,
    pub(super) failure: Mutex<Option<CollectionStop>>,
    /// Every read is refused with this.
    pub(super) refusal: Mutex<Option<SourceRefusal>>,
    pub(super) database: Mutex<DatabaseIdentity>,
    /// The server that answers each connection. Left out, it doesn't say who it is.
    pub(super) servers: Mutex<BTreeMap<&'static str, SourcePartition>>,
    /// This connection leads to a database of its own.
    pub(super) elsewhere: Mutex<Option<(String, DatabaseIdentity)>>,
    pub(super) target_override: Mutex<Option<CollectionTarget>>,
    pub(super) resource_bounds: Mutex<Option<(String, String)>>,
    pub(super) observed_at: Mutex<String>,
    pub(super) status: Mutex<CollectionStatus>,
    pub(super) state_sources: Mutex<Option<Vec<StateSourceCoverage>>>,
    pub(super) reference_coverage: Mutex<ReferenceCoverage>,
    pub(super) description_override: Mutex<Option<CollectionDescription>>,
    /// The connection of every read, in order.
    pub(super) reads: Mutex<Vec<String>>,
    /// The next read of this connection is lost, and nobody knows whether it still runs.
    pub(super) loses: Mutex<Option<String>>,
    pub(super) unsettled: Mutex<Vec<UnsettledRead>>,
    /// These saved connections can't be used.
    pub(super) wrong: Mutex<Vec<&'static str>>,
    /// The engine of this connection declares these reads.
    pub(super) recipes: Mutex<Option<(&'static str, Vec<RecipeDescriptor>)>>,
    /// The queue refuses this connection, because it remembers a lost read.
    pub(super) refused: Mutex<Option<String>>,
    /// What the server says about the lost read, one answer for each question. Nothing more to say means no answer.
    pub(super) answers: Mutex<std::collections::VecDeque<ReadEnd>>,
    pub(super) questions: Mutex<Vec<tokio::time::Instant>>,
    /// While this is set, a server answers a question only when it is told to.
    pub(super) silent: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// What the record of the next lost read says about its sessions.
    pub(super) sessions: Mutex<RecordedSessions>,
    /// The sessions with which a hold ended by time.
    pub(super) ended: Mutex<Vec<RecordedSessions>>,
    /// How long the server keeps its samples, as its engine declares it.
    pub(super) keeps_seconds: Mutex<Option<u32>>,
    /// What the sessions of the next read show of a statement.
    pub(super) shows: Mutex<Option<SeenStatement>>,
    /// The check before each read finds this load too high.
    pub(super) too_high: Mutex<Option<culprit_model::error::PressureReading>>,
}
impl Backend {
    fn database_of(&self, connection: &str) -> DatabaseIdentity {
        let elsewhere = self.elsewhere.lock().unwrap().clone().filter(|(other, _)| other == connection);
        elsewhere.map_or_else(|| self.database.lock().unwrap().clone(), |(_, database)| database)
    }
    fn start(&self, connection: &str) -> Result<()> {
        self.reads.lock().unwrap().push(connection.into());
        if self.loses.lock().unwrap().take_if(|lost| lost == connection).is_none() {
            return Ok(());
        }
        self.unsettled.lock().unwrap().push(UnsettledRead {
            connection: connection.into(),
            observation_id: "a".repeat(32),
            started_unix_seconds: None,
            // The lost read may still have its owner when the runner looks for the first time.
            owned: true,
            unreadable: None,
            sessions: self.sessions.lock().unwrap().clone(),
        });
        Err(CollectionStop::CancellationUnconfirmed.error())
    }
    pub(super) fn new() -> Self {
        Self {
            requests: Mutex::new(vec![]),
            discoveries: Mutex::new(0),
            failure: Mutex::new(None),
            refusal: Mutex::default(),
            database: Mutex::new(DatabaseIdentity::server(
                culprit_model::EngineId::from_static("mssql"),
                "fixture",
                "loopback.invalid",
                1433,
                None,
            )),
            servers: Mutex::default(),
            elsewhere: Mutex::default(),
            target_override: Mutex::new(None),
            resource_bounds: Mutex::new(None),
            observed_at: Mutex::new("2026-11-10T12:00:00Z".into()),
            status: Mutex::new(CollectionStatus::Complete),
            state_sources: Mutex::new(None),
            reference_coverage: Mutex::new(
                culprit_core::telemetry::ObservationReferences::default().coverage(true, None),
            ),
            description_override: Mutex::new(None),
            reads: Mutex::default(),
            loses: Mutex::default(),
            unsettled: Mutex::default(),
            wrong: Mutex::default(),
            recipes: Mutex::default(),
            refused: Mutex::default(),
            answers: Mutex::default(),
            questions: Mutex::default(),
            silent: Mutex::default(),
            sessions: Mutex::default(),
            ended: Mutex::default(),
            keeps_seconds: Mutex::default(),
            shows: Mutex::default(),
            too_high: Mutex::default(),
        }
    }
}
#[async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Backend {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn validate_target(&self, connection: &str) -> Result<()> {
        if self.wrong.lock().unwrap().contains(&connection) {
            return Err(culprit_model::Error::invalid(format!("{connection} is wrong")));
        }
        Ok(())
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        let keeps_seconds = *self.keeps_seconds.lock().unwrap();
        let samples = keeps_seconds.map(|_| RecipeDescriptor {
            id: "fixture.samples".into(),
            version: 1,
            purpose: culprit_protocol::RecipePurpose::Baseline,
            selector: RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
            subjects: vec![culprit_protocol::recipes::RecipeSubject::Database],
            budget: CollectionBudget::default(),
            admission: RecipeAdmission::Unqualified,
            keeps_seconds,
            uses: None,
            late_by_seconds: 0,
        });
        let recipes = self.recipes.lock().unwrap();
        let declared = recipes.iter().filter(|(name, _)| *name == connection).flat_map(|(_, recipes)| recipes.clone());
        Ok(declared.chain(samples).collect())
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads { reads: self.unsettled.lock().unwrap().clone(), unreadable: vec![] })
    }
    async fn check_lost_read(&self, observation_id: &str) -> ReadEnd {
        self.questions.lock().unwrap().push(tokio::time::Instant::now());
        let silent = self.silent.lock().unwrap().clone();
        if let Some(until) = silent {
            until.notified().await;
        }
        let next = self.answers.lock().unwrap().pop_front();
        if next == Some(ReadEnd::Ended) {
            self.unsettled.lock().unwrap().retain(|read| read.observation_id != observation_id);
        }
        next.unwrap_or(ReadEnd::Unknown(EndUnknown::NoAnswer))
    }
    async fn end_lost_read(&self, observation_id: &str, sessions: &RecordedSessions) -> bool {
        self.ended.lock().unwrap().push(sessions.clone());
        self.unsettled.lock().unwrap().retain(|read| read.observation_id != observation_id);
        true
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        let window = admission.start.admit(&request.budget).await;
        window.and_then(|window| window.check_start()).map_err(FleetMetadataFailure::not_started)?;
        self.start(connection)?;
        *self.discoveries.lock().unwrap() += 1;
        // A run on the real clock is long after the day of these two hours, so it finds none.
        let same_day = request.bounds()?.1 < now() + chrono::TimeDelta::days(1);
        let page = IntervalDiscoveryPage {
            partition: SourcePartition::Target,
            database: self.database_of(connection),
            source: "query_store".into(),
            observed_at: "2026-11-10T12:00:00Z".into(),
            metadata_from: Some(request.from.clone()),
            records: Some(true),
            intervals: if same_day { vec![interval(10), interval(11)] } else { vec![] },
            next_cursor: None,
        };
        assert!(page.matches_request(request));
        Ok(page)
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        _: &mut Outbox,
        _: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        if let Err(error) = self.validate_target(connection) {
            let source_work = SourceWorkState::NotStarted;
            return FleetCaptureOutcome { result: Err(error), diagnostic: None, source_work, attempt: None };
        }
        let result = async {
            admission.start.admit(&request.budget).await?.check_start()?;
            self.start(connection)?;
            let too_high = self.too_high.lock().unwrap().clone();
            if let Some(load) = too_high.filter(|_| admission.when_busy == WhenBusy::WaitsForRoom) {
                return Err(load.refusal());
            }
            self.requests.lock().unwrap().push(request.clone());
            let shown = self.shows.lock().unwrap().take();
            if let (Some(statement), Some(seen)) = (shown, &admission.statements) {
                seen.keep(&self.database_of(connection).into(), vec![statement]).await?;
            }
            if self.refused.lock().unwrap().as_deref() == Some(connection) {
                return Err(OutboxProblem::SourceUnconfirmed.error());
            }
            if let Some(failure) = self.failure.lock().unwrap().take() {
                return Err(failure.error());
            }
            if let Some(refusal) = self.refusal.lock().unwrap().clone() {
                return Err(refusal.into_error());
            }
            let observation = match &request.selection {
                CollectionSelection::QueryHistory { from, .. } => {
                    SourceObservation::QueryHistory(QueryHistoryDescription {
                        recording: culprit_protocol::IntervalRecording::Throughout,
                        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
                        acquisition_owner: None,
                        population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
                        population_catalog: None,
                        waits: None,
                        interval: if work::parse_time(from).unwrap().hour() == 10 {
                            interval(10)
                        } else {
                            interval(11)
                        },
                        dimensions: [("replica_group_id".into(), vec!["0".into()])].into(),
                        native_properties: [
                            ("capture_mode".into(), "ALL".into()),
                            ("waits_capture_enabled".into(), (true).to_string()),
                        ]
                        .into(),
                    })
                }
                CollectionSelection::Snapshot { dataset, input: None } => {
                    let sources = self
                        .state_sources
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| vec![StateSourceCoverage::collected("fixture".into(), 0)]);
                    SourceObservation::plain_snapshot(StateSnapshotDescription {
                        dataset: *dataset,
                        observed_from: "2026-11-10T12:00:00Z".into(),
                        observed_until: "2026-11-10T12:00:01Z".into(),
                        records: sources.iter().map(|source| source.records).sum(),
                        sources,
                    })
                }
                CollectionSelection::ResourceHistory { from, until } => {
                    let (available_from, available_until) =
                        self.resource_bounds.lock().unwrap().clone().unwrap_or_else(|| (from.clone(), until.clone()));
                    SourceObservation::retained_samples(SampleHistoryDescription {
                        from: from.clone(),
                        until: until.clone(),
                        observed_at: self.observed_at.lock().unwrap().clone(),
                        available_from: Some(available_from),
                        available_until: Some(available_until),
                        expected_samples: 0,
                        nominal_period_ms: Some(15_000),
                    })
                }
                _ => match &*self.description_override.lock().unwrap() {
                    Some(source) => source.observation.clone(),
                    None => return Err(state_failed()),
                },
            };
            let target = self.target_override.lock().unwrap().clone().unwrap_or_else(|| match &request.subject {
                CollectionSubject::Database => self.database_of(connection).into(),
                CollectionSubject::ConfiguredConnection { .. } => {
                    panic!("native fleet cannot schedule collector control")
                }
                CollectionSubject::Shared { resource } => CollectionTarget::Shared(resource.clone()),
            });
            Ok(CollectionManifest {
                investigation: None,
                format_version: EXPORT_FORMAT_VERSION,
                capture: CaptureIdentity {
                    observation_id: format!("test-{}", self.requests.lock().unwrap().len()),
                    revision: None,
                },
                started_at: "2026-11-10T12:00:00Z".into(),
                finished_at: Some("2026-11-10T12:00:01Z".into()),
                request,
                description: Some(self.description_override.lock().unwrap().clone().unwrap_or(CollectionDescription {
                    partition: self.servers.lock().unwrap().get(connection).cloned().unwrap_or(SourcePartition::Target),
                    target,
                    source: "query_store".into(),
                    continuity: SourceContinuity::Unverified,
                    observation,
                })),
                status: self.status.lock().unwrap().clone(),
                source_queries: 1,
                read_metrics: None,
                stopped_read: None,
                directory_synced: true,
                files: vec![],
                references: self.reference_coverage.lock().unwrap().clone(),
            })
        }
        .await;
        FleetCaptureOutcome { result, diagnostic: None, source_work: SourceWorkState::Quiescent, attempt: None }
    }
}
pub(super) fn interval(hour: u32) -> TelemetryInterval {
    TelemetryInterval {
        native_id: hour.to_string(),
        from: format!("2026-11-10T{hour:02}:00:00Z"),
        until: format!("2026-11-10T{:02}:00:00Z", hour + 1),
    }
}
pub(super) fn inventory(collection: ScheduledCollection) -> FleetInventory {
    FleetInventory {
        targets: vec![FleetTarget {
            id: "fixture".into(),
            subject: culprit_protocol::CollectionSubject::Database,
            connection: "fixture".into(),
            shard: "one".into(),
            admission_group: "pool".into(),
            schedules: vec![FleetSchedule {
                id: "test".into(),
                every_seconds: 60,
                jitter_seconds: 0,
                collection,
                budget: CollectionBudget::default(),
            }],
        }],
    }
}
/// So small that the scheduler takes the read for a poll that looks for incidents.
#[cfg(test)]
pub(super) fn budget_of_a_poll() -> CollectionBudget {
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 15_000, max_queries: 12, ..Default::default() }
}
#[cfg(test)]
pub(super) fn servers(collection: ScheduledCollection) -> FleetInventory {
    let mut inventory = inventory(collection);
    let target = inventory.targets.remove(0);
    for (name, group) in [("first", "pool"), ("second", "pool"), ("other", "server")] {
        let mut target = target.clone();
        (target.id, target.connection, target.admission_group) = (name.into(), name.into(), group.into());
        inventory.targets.push(target);
    }
    inventory
}
pub(super) fn periodic_job(work: Work) -> Job {
    let Work::Scheduled(job) = work else { panic!("expected a configured periodic job") };
    job
}
pub(super) fn admitted(backend: &dyn FleetBackend<BuiltinCaptureFiles>) -> AdmittedBackend<'_> {
    AdmittedBackend::new(backend, tokio::time::Instant::now())
}
#[cfg(test)]
pub(super) fn job(inventory: &FleetInventory) -> Job {
    periodic_job(Scheduler::new(inventory, "one").unwrap().take(Duration::ZERO).unwrap().unwrap())
}
pub(super) fn now() -> chrono::DateTime<chrono::Utc> {
    work::parse_time("2026-11-10T12:00:00Z").unwrap()
}
pub(super) async fn outbox(path: &std::path::Path) -> Outbox {
    let mut value =
        Outbox::create(crate::collector::capture::test_capture_admission(), path, OutboxLimits::default()).unwrap();
    value.recover().await.unwrap();
    value
}

pub(super) fn database_and_pool_inventory() -> FleetInventory {
    let mut inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let mut pool = inventory.targets[0].clone();
    pool.id = "pool-owner".into();
    pool.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    };
    inventory.targets.push(pool);
    inventory
}

pub(super) fn subject_jobs(inventory: &FleetInventory) -> [Job; 2] {
    let mut scheduler = Scheduler::new(inventory, "one").unwrap();
    let database = periodic_job(scheduler.take_allowed(Duration::ZERO, |_| true).unwrap().unwrap());
    scheduler.finish(Duration::ZERO, scheduler::Outcome::Complete).unwrap();
    let pool = periodic_job(scheduler.take_allowed(Duration::from_secs(60), |_| true).unwrap().unwrap());
    [database, pool]
}

/// Exercises the actual collector guard against a provider that returns evidence for another pool.
pub async fn rejected_pool_capture() -> (FleetInventory, FleetCollectionEvent) {
    let root = tempfile::tempdir().unwrap();
    let inventory = database_and_pool_inventory();
    let [_, job] = subject_jobs(&inventory);
    let journal = FleetJournal::open(&root.path().join("state"), &inventory, "one").await.unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let CollectionSubject::Shared { mut resource } = job.subject.clone() else { unreachable!() };
    resource.native = NativeIdentity::new("unrelated-pool");
    *backend.target_override.lock().unwrap() = Some(CollectionTarget::Shared(resource));
    let result = work::execute(
        &admitted(&backend),
        &journal,
        &mut CaptureStorage::local(&mut outbox),
        &job,
        &CancellationToken::new(),
        now(),
    )
    .await
    .unwrap();
    let checkpoint = journal.load(&job.key).await.unwrap();
    assert!(checkpoint.target.is_none());
    assert!(checkpoint.last_until.is_none());
    assert_eq!(checkpoint.pending.unwrap().subject, job.subject);
    (inventory, result.event)
}

#[path = "fixture/simulation.rs"]
pub mod simulation;

#[path = "fixture/incomplete_capture.rs"]
mod incomplete_capture;
pub use incomplete_capture::incomplete_capture_events;
