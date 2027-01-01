//! A check that looks at the rows of a read as they are says the same about a live database and about a saved capture of it. Every
//! such read of an engine's table is played both ways, so a new one needs no test here.
use culprit_check_kit::{evidence::requirements::Requirement, own_checks::OwnChecks};
use culprit_clickhouse_knowledge::{
    evidence::ClickhouseFact,
    reads::{RecipeKind, SAVED_READS, SavedRead, recipes},
};
use culprit_clickhouse_provider::troubles::{once_approved, without_trouble};
use culprit_core::{
    Finding, Observation,
    evidence::{EvidenceCapture, ObjectRecoveryReader},
    telemetry::{
        ActivityObservation, CollectionDescription, CollectionRead, CollectionRequest, CollectionSelection,
        RecipeSelector, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryCollection,
        TelemetryRecord,
    },
};
use culprit_evidence::{
    analytical::{
        evidence::{EvidenceFamily, EvidenceReadBudget, EvidenceReader},
        indexes::ProjectionIndexes,
    },
    delivery::recovery::reopen,
};
use culprit_model::{
    EngineId, ErrorCode, Result, Severity, Source, check_evidence::CheckStatus, coverage::SourceState,
    derived_diagnosis::DerivedDisplayContext, snapshot_options::SnapshotOptions,
};
use culprit_mssql::reads::Example;
use culprit_mssql_provider::native_test_support::scripted::recorded::{Needed, provider, scanned};
use culprit_mysql_knowledge::{
    facts::MysqlFact,
    reads::{InstanceRead, TRIED},
};
use culprit_portable_roster::engine_ids;
use culprit_postgres_knowledge::{
    facts::PostgresFact,
    reads::{Read, checked::checked_reads},
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, connection::ConnectionSpec};
use culprit_provider_roster::mssql::test_support::bind;
use culprit_read::scripted_trouble::{Has, Running};
use culprit_sqlite_knowledge::{evidence::SqliteFact, reads::READS};
use culprit_workspace::{
    ChecksSynthesizer, Provider, TelemetryRequest,
    fixture_admission::{ReadOnlyFixture, analyze_fixture},
    registry,
};
use culprit_yugabyte_knowledge::evidence::YugabyteFact;
use std::sync::Arc;

type MssqlFact = culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, Observation>;

/// What a check said to a reader. Only the place of the row differs between a scan and a saved capture.
#[derive(Debug, PartialEq)]
struct Said {
    /// `None` if the check didn't run.
    status: Option<CheckStatus>,
    findings: Vec<(String, String, String, Severity)>,
}

impl Said {
    fn of<'a>(
        check: &str,
        mut statuses: impl Iterator<Item = (&'a str, CheckStatus)>,
        findings: impl Iterator<Item = &'a Finding>,
    ) -> Self {
        let status = statuses.find(|(id, _)| *id == check).map(|(_, status)| status);
        let found = findings.filter(|finding| finding.check == check);
        let said = found.map(|one| (one.id.to_string(), one.title.clone(), one.summary.clone(), one.severity));
        Self { status, findings: said.collect() }
    }

    fn found_something(&self) -> bool {
        self.status == Some(CheckStatus::Findings) && !self.findings.is_empty()
    }

    /// Nothing was found, and the check says that it looked.
    fn found_nothing(&self) -> bool {
        self.status == Some(CheckStatus::Assessed) && self.findings.is_empty()
    }

    /// Nothing was found, and nobody says that nothing is there.
    fn is_unknown(&self) -> bool {
        matches!(self.status, Some(CheckStatus::InsufficientEvidence | CheckStatus::Unavailable))
            && self.findings.is_empty()
    }
}

/// A read and one of the checks that look at its rows.
struct Looked {
    engine: EngineId,
    recipe: &'static str,
    source: &'static Source,
    check: &'static str,
}

/// Each check of the engine that names this source as what it needs.
fn looked<Fact: OwnChecks>(engine: EngineId, recipe: &'static str, source: &'static Source) -> Vec<Looked> {
    let needs = |requirement: &Requirement<'_>| match requirement {
        Requirement::Source(name) => *name == source.name,
        Requirement::Additional(names) => names.contains(&source.name),
        _ => false,
    };
    let own = Fact::CHECKS.iter().filter(|own| own.declaration.requires.iter().any(needs));
    let checks: Vec<_> = own.map(|own| own.declaration.id.as_str()).collect();
    assert!(!checks.is_empty(), "{recipe}: a scan asks it, and no check needs its source");
    checks.into_iter().map(|check| Looked { engine: engine.clone(), recipe, source, check }).collect()
}

impl Looked {
    /// From a scan of the database, with the end of the source.
    async fn live(&self, provider: &dyn Provider) -> (Said, SourceState) {
        let options = SnapshotOptions { plans: 0, top_queries: 1, ..Default::default() };
        let roster = culprit_portable_roster::builtin_roster();
        let acquired = provider.acquire("fixture", &options).await.unwrap();
        let scan = acquired.compose(roster.require(&self.engine).unwrap(), &roster).unwrap();
        let ends: Vec<_> = scan.sources.iter().filter(|ended| ended.source == self.source.name).collect();
        let [end] = &ends[..] else { panic!("the scan says once how {} ended", self.source.name) };
        let state = end.state;
        let report = analyze_fixture(scan);
        let statuses = report.assessments.iter().map(|assessed| (assessed.check.as_str(), assessed.status));
        (Said::of(self.check, statuses, report.findings.iter()), state)
    }

    /// The same, from a server that has this for the read.
    async fn live_with(&self, has: Has, server: &Running, spec: &ConnectionSpec, on: &str) -> Said {
        let (said, state) = self.live(&*registry::provider(spec).unwrap()).await;
        assert_eq!(server.unknown.all(), [""; 0], "{on}");
        let (is_right, ends) = match has {
            Has::ItsExample => (said.found_something(), SourceState::Collected),
            Has::NoRow => (said.found_nothing(), SourceState::Empty),
            Has::NoRight => (said.is_unknown(), SourceState::Unavailable),
        };
        assert!(is_right && state == ends, "{on}: {state:?}, {said:?}");
        said
    }

    /// Two equal servers, so neither of both ways finds what the other one left.
    async fn is_the_same_both_ways(
        &self,
        subject: CollectionSubject,
        start: impl AsyncFn(Has) -> (Running, ConnectionSpec),
    ) {
        for has in EACH {
            let on = format!("{} on a server with {has:?} for {}", self.check, self.source.name);
            let (server, spec) = start(has).await;
            let now = self.live_with(has, &server, &spec, &on).await;
            let (server, spec) = start(has).await;
            let later = self.saved(&*registry::provider(&spec).unwrap(), subject.clone()).await;
            assert_eq!(server.unknown.all(), [""; 0], "{on}");
            match later {
                Ok(later) => assert_eq!(now, later, "{on}"),
                // A capture of this read alone has nothing to save without the right.
                Err(error) => {
                    assert!(has == Has::NoRight && error.code == ErrorCode::PermissionDenied, "{on}: {error:?}");
                }
            }
        }
    }

    /// From what a collector saves. An error if it gets no capture at all.
    async fn saved(&self, provider: &dyn Provider, subject: CollectionSubject) -> Result<Said> {
        let (source, rows) = self.captured(provider, subject).await?;
        self.said_about(source, rows).await
    }

    async fn said_about(&self, source: CollectionDescription, rows: Vec<TelemetryRecord>) -> Result<Said> {
        let snapshot = source.observation.snapshot().unwrap().clone();
        let capture = seal_between(source, rows, &snapshot.observed_from, &snapshot.observed_until).await;
        let (pipeline, roster) =
            (culprit_core::analysis::Pipeline::builtin(), culprit_portable_roster::builtin_roster());
        let checks = ChecksSynthesizer::new_in(Arc::new(pipeline), "all-checks", Arc::new(roster)).unwrap();
        let shown =
            DerivedDisplayContext { connection_alias: "fixture".into(), environment: None, database_name: None };
        let output = checks.synthesize_captures(&capture, &[], &snapshot.observed_until, &shown)?;
        output.validate()?;
        // Each finding leads to the saved row that it rests on.
        assert!(output.findings.iter().all(|found| !found.inputs.is_empty()), "{}", self.recipe);
        let evaluations = &output.description.finding_evaluations;
        let statuses = evaluations.checks.iter().map(|ran| (ran.check.as_str(), ran.status));
        Ok(Said::of(self.check, statuses, output.findings.iter().map(|found| &found.finding)))
    }

    async fn captured(
        &self,
        provider: &dyn Provider,
        subject: CollectionSubject,
    ) -> Result<(CollectionDescription, Vec<TelemetryRecord>)> {
        let recipes = registry::registration(self.engine.clone()).unwrap().telemetry_recipes().to_vec();
        let recipe = recipes.iter().find(|recipe| recipe.id == self.recipe).unwrap();
        let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = recipe.selector else {
            panic!("{} is no snapshot", self.recipe)
        };
        let selection = CollectionSelection::plain_snapshot(dataset);
        let budget = CollectionBudget::default().intersection(&recipe.budget);
        let request = CollectionRequest { subject, selection, budget };
        let mut source = provider.as_telemetry().unwrap().telemetry_source(TelemetryRequest::Ordinary(&request))?;
        let description = source.describe().await?;
        let CollectionRead::Page { records, next_cursor: None } = source.read_page(dataset.stream(), None).await?
        else {
            panic!("{} has one page", self.recipe)
        };
        let completed = description.completed(source.finish().await?)?.expect("nothing stopped the read");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        Ok((completed, records))
    }
}

const EACH: [Has; 3] = [Has::ItsExample, Has::NoRow, Has::NoRight];

/// A connection to a simulated server. They all know a database with this name.
fn connected(engine: EngineId, server: &Running, without_tls: (&str, &str)) -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(engine),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options: [(without_tls.0.into(), without_tls.1.into())].into(),
        ..Default::default()
    }
}

/// The capture after its whole way through the archive.
async fn seal_between(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    from: &str,
    until: &str,
) -> EvidenceCapture {
    let streams = source.observation.collection().streams();
    let families: Vec<_> = streams.iter().filter_map(|stream| EvidenceFamily::from_stream(*stream)).collect();
    let fixture = ReadOnlyFixture::capture_at(source, records, 1, from, until).await;
    let transport = fixture.transport();
    let recovery = ObjectRecoveryReader::open(transport.clone(), fixture.contract).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    let reader = EvidenceReader::new(fixture.store, Arc::new(ProjectionIndexes::new(transport)));
    reader.read_capture(&range, &families, EvidenceReadBudget::default(), None).await.unwrap()
}

#[tokio::test]
async fn a_check_says_the_same_about_a_live_sql_server_and_about_a_saved_capture_of_it() {
    for example in &Example::all() {
        for looked in looked::<MssqlFact>(engine_ids::MSSQL, example.read.id, example.source) {
            for server in &example.servers {
                let on = format!("{} on {:?}", looked.check, server.product);
                let (now, state) = looked.live(&*bind(scanned(server, None))).await;
                assert!(now.found_something() && state == SourceState::Collected, "{on}: {state:?}, {now:?}");
                let later = looked.saved(&*bind(provider(server, None).0), server.subject.clone()).await;
                assert_eq!(now, later.unwrap(), "{on}");

                let lacks = server.rights(example.read);
                assert!(!lacks.is_empty(), "{on}: which right does it need?");
                for lacks in &lacks {
                    let on = format!("{on} without {lacks:?}");
                    let (now, state) = looked.live(&*bind(scanned(server, Some(lacks)))).await;
                    assert!(now.is_unknown() && state == SourceState::Unavailable, "{on}: {state:?}, {now:?}");
                    // Without the right to prove whose rows these are, a collector saves no capture that a check could read.
                    match looked.saved(&*bind(provider(server, Some(lacks)).0), server.subject.clone()).await {
                        Ok(later) => assert!(later.is_unknown(), "{on}: {later:?}"),
                        Err(error) => {
                            assert!(matches!(lacks.needed, Needed::ByTheProof), "{on}: {error:?}");
                            assert_eq!(error.code, ErrorCode::PermissionDenied, "{on}: {error:?}");
                        }
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn a_check_says_the_same_about_a_file_and_about_a_saved_capture_of_it() {
    let scratch = tempfile::tempdir().unwrap();
    let file = |name: &str, contents: &str| {
        let path = scratch.path().join(name);
        rusqlite::Connection::open(&path).unwrap().execute_batch(contents).unwrap();
        registry::provider(&ConnectionSpec {
            engine: Some(engine_ids::SQLITE),
            database: Some(path.to_string_lossy().into()),
            ..Default::default()
        })
        .unwrap()
    };
    for (read, source) in READS.iter().filter_map(|read| Some((read, read.checked?.source()))) {
        for looked in looked::<SqliteFact>(engine_ids::SQLITE, read.id, source) {
            let example = file(&format!("{}.sqlite", looked.check), read.dataset.example());
            let (now, state) = looked.live(&*example).await;
            assert!(now.found_something() && state == SourceState::Collected, "{}: {state:?}, {now:?}", looked.check);
            assert_eq!(now, looked.saved(&*example, CollectionSubject::Database).await.unwrap(), "{}", looked.check);

            let healthy =
                file(&format!("{}-healthy.sqlite", looked.check), "CREATE TABLE orders(id INTEGER PRIMARY KEY);");
            let (now, _) = looked.live(&*healthy).await;
            assert!(now.found_nothing(), "{}: {now:?}", looked.check);
            assert_eq!(now, looked.saved(&*healthy, CollectionSubject::Database).await.unwrap(), "{}", looked.check);
        }
    }
}

/// A server that nobody has asked yet, and a connection to it.
async fn clickhouse(read: &'static SavedRead, has: Has) -> (Running, ConnectionSpec) {
    let server = without_trouble(read, has).await;
    let spec = connected(engine_ids::CLICKHOUSE, &server, ("sslmode", "disable"));
    (server, spec)
}

#[tokio::test]
async fn a_check_says_the_same_about_a_live_clickhouse_server_and_about_a_saved_capture_of_it() {
    // One capture asks all of them.
    let recipe = recipes().find(|recipe| recipe.kind == RecipeKind::Operational).unwrap().id;
    for read in SAVED_READS {
        let Some(checked) = read.checked else { continue };
        for looked in looked::<ClickhouseFact>(engine_ids::CLICKHOUSE, recipe, checked.source()) {
            for has in EACH {
                let on = format!("{} on a server with {has:?} for {}", looked.check, looked.source.name);
                let (scanned, spec) = clickhouse(read, has).await;
                let now = looked.live_with(has, &scanned, &spec, &on).await;
                let (asked, spec) = clickhouse(read, has).await;
                let provider = registry::provider(&spec).unwrap();
                let (mut source, mut rows) = looked.captured(&*provider, CollectionSubject::Database).await.unwrap();
                // No capture sends a read before its approval. Then nobody says that there is nothing.
                if read.approval.servers().is_none() {
                    let without = looked.said_about(source.clone(), rows.clone()).await.unwrap();
                    assert_eq!(without, Said { status: None, findings: vec![] }, "{on}");
                    let snapshot = source.observation.snapshot().unwrap().clone();
                    let (more, read_now) = once_approved(&spec, read).await.unwrap();
                    rows.extend(more.into_iter().map(|fact| {
                        let (source, key, fact) = fact.into_parts();
                        TelemetryRecord::Operational(Observation::engine_sample(source, key, fact.into()))
                    }));
                    let whole = StateSnapshotDescription::of_rows(
                        SnapshotDataset::Operational,
                        [snapshot.observed_from, snapshot.observed_until],
                        rows.len(),
                        [snapshot.sources, read_now].concat(),
                    );
                    source.observation = SourceObservation::plain_snapshot(whole.unwrap());
                }
                assert_eq!(asked.unknown.all(), [""; 0], "{on}");
                assert_eq!(now, looked.said_about(source, rows).await.unwrap(), "{on}");
            }
        }
    }
}

/// On each release that the read has a recording of.
#[tokio::test]
async fn a_check_says_the_same_about_a_live_mysql_server_and_about_a_saved_capture_of_it() {
    for read in InstanceRead::ALL.iter().map(|read| read.declared()) {
        let Some(checked) = read.checked else { continue };
        let recordings = TRIED.iter().find(|tried| tried.id == read.id).unwrap().recordings;
        for looked in looked::<MysqlFact<(), (), ()>>(engine_ids::MYSQL, read.id, checked.source()) {
            for recording in recordings() {
                let start = |has| culprit_mysql_provider::troubles::without_trouble(recording.clone(), has);
                let (_, subject) = start(Has::NoRow).await;
                let connect = async |has| {
                    let (server, _) = start(has).await;
                    let spec = connected(engine_ids::MYSQL, &server, ("ssl-mode", "DISABLED"));
                    (server, spec)
                };
                looked.is_the_same_both_ways(subject, connect).await;
            }
        }
    }
}

#[tokio::test]
async fn a_check_says_the_same_about_a_live_postgresql_server_and_about_a_saved_capture_of_it() {
    for (read, checked) in checked_reads() {
        let id = Read::Page(read).declared().id;
        for looked in looked::<PostgresFact<(), (), (), (), (), ()>>(engine_ids::POSTGRES, id, checked.source()) {
            let start = async |has| {
                let server = culprit_postgres_provider::native_test_support::troubles::without_trouble(read, has).await;
                let spec = connected(engine_ids::POSTGRES, &server, ("sslmode", "disable"));
                (server, spec)
            };
            looked.is_the_same_both_ways(CollectionSubject::Database, start).await;
        }
    }
}

#[tokio::test]
async fn a_check_says_the_same_about_a_live_yugabytedb_node_and_about_a_saved_capture_of_it() {
    for read in culprit_yugabyte_knowledge::reads::READS {
        let Some(checked) = read.checked else { continue };
        for looked in looked::<YugabyteFact<()>>(engine_ids::YUGABYTE, read.declared.id, checked.source()) {
            for recording in (read.recordings)() {
                let start = async |has| {
                    let node = culprit_yugabyte_provider::troubles::without_trouble(recording.clone(), has).await;
                    let spec = connected(engine_ids::YUGABYTE, &node, ("sslmode", "disable"));
                    (node, spec)
                };
                looked.is_the_same_both_ways(CollectionSubject::Database, start).await;
            }
        }
    }
}
