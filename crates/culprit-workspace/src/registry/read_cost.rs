//! Sends the reads of one engine to a server that a measuring script owns, for `dev/read_cost.py`. The script brings the
//! server to a size and asks the server itself what each read cost. So this test names no engine and measures nothing but
//! time. It says READY before each read and COST after it, and each time it waits until the script has noted its numbers.
//!
//! A read goes the way that the collector sends it, with the approval that it has. The records of its answer go into a file
//! of the script, which knows what it put on the server and has to find it there.
//!
//! Some reads answer a question about an open case. The script makes the trouble and says so, and then the reads that show
//! it first have to open the case that asks.
use super::*;
use culprit_core::telemetry::{
    ActivityCaptureHeader, CollectionDescription, CollectionRead, CollectionRequest, CollectionSelection,
    RecipeAdmission, RecipeCostScope, RecipeDescriptor, RecipeSelector, SourceCompletion, SourceObservation,
    TelemetryCollection, TelemetrySource,
};
use culprit_model::{SourceState, StateSourceCoverage, error::SourceRefusal, plan::digest};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, RecipePurpose, ResourceDiscoveryRequest,
    activity::{BlockingClosureStatus, MissingPart},
    recipes::RecipeSubject,
};
use culprit_provider_roster::{SourceProfileAdmission, TelemetryRequest};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{BufRead, Write},
    path::PathBuf,
    time::Instant,
};

mod open_case;

/// What the script passes. The password comes in a variable of its own.
#[derive(Deserialize)]
struct Settings {
    engine: EngineId,
    port: u16,
    database: String,
    user: String,
    options: std::collections::BTreeMap<String, String>,
    reads: BTreeSet<String>,
    /// Where the records of the last answer go, one in each line.
    records: PathBuf,
    rounds: u32,
    budget: CollectionBudget,
    /// The time that a read of a history asks for.
    from: String,
    until: String,
    /// The script has made a trouble that opens a case, and the case asks for these reads. So often the reads that open it
    /// are sent at most. `0` without a trouble.
    #[serde(default)]
    case_polls: usize,
}

impl Settings {
    fn from_environment() -> Self {
        let text = std::env::var("CULPRIT_READ_COST").expect("the settings of the measuring script");
        serde_json::from_str(&text).unwrap()
    }

    fn connection(&self) -> ConnectionSpec {
        ConnectionSpec {
            engine: Some(self.engine.clone()),
            host: "127.0.0.1".into(),
            port: Some(self.port),
            database: Some(self.database.clone()),
            user: Some(self.user.clone()),
            options: self.options.clone().into_iter().collect(),
            password: Some(std::env::var("CULPRIT_READ_COST_PASSWORD").unwrap().into()),
            ..Default::default()
        }
    }

    /// `None` for a question about something that only an open case names.
    fn selection(&self, recipe: &RecipeDescriptor) -> Option<CollectionSelection> {
        let RecipeSelector::Collection(collection) = &recipe.selector else { return None };
        let (from, until) = (self.from.clone(), self.until.clone());
        Some(match collection {
            TelemetryCollection::Activity => CollectionSelection::plain_activity(),
            TelemetryCollection::Snapshot(dataset) => CollectionSelection::plain_snapshot(*dataset),
            TelemetryCollection::QueryHistory => CollectionSelection::QueryHistory { from, until },
            TelemetryCollection::ResourceHistory => CollectionSelection::ResourceHistory { from, until },
            TelemetryCollection::DeadlockHistory => CollectionSelection::DeadlockHistory { from, until, after: None },
            _ => return None,
        })
    }
}

/// The way that a read goes to the server. The collector sends only what has an approval, and refuses a release that the
/// approval doesn't cover. The other ways are for what is measured before anybody can approve it.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Way {
    Approved,
    WithoutApproval,
    WithoutApprovalForThisRelease,
}

impl Way {
    fn of(recipe: &RecipeDescriptor) -> Self {
        match &recipe.admission {
            RecipeAdmission::BuiltinSafety(_) => Self::Approved,
            _ => Self::WithoutApproval,
        }
    }

    /// Such an answer is approved only for what a case names, also if a person can ask for the same list without a case.
    fn needs_a_case(self, recipe: &RecipeDescriptor) -> bool {
        self == Self::Approved && recipe.purpose == RecipePurpose::Investigation
    }

    /// The approval of an answer to a case is for the `scope` that the case names. Only a schedule has profiles, so the
    /// collector sends such an answer without one, and so does this.
    fn open(
        self,
        registration: &ProviderRegistration,
        provider: &dyn Provider,
        recipe: &RecipeDescriptor,
        request: &CollectionRequest,
        scope: Option<&RecipeCostScope>,
    ) -> Result<Box<TelemetrySource>> {
        let telemetry = provider.telemetry()?;
        let source = match (&recipe.admission, self) {
            (RecipeAdmission::BuiltinSafety(policy), Self::Approved) => {
                let (route, budget) = (digest(b"the measured server"), request.budget.clone());
                let profile =
                    SourceProfileAdmission::for_builtin(route, *policy.clone(), scope.cloned(), budget, || true)?;
                if scope.is_none() {
                    registration.profile_source(provider, request, &profile)
                } else if registration.verify_builtin_safety(policy)? {
                    telemetry.telemetry_source(TelemetryRequest::Profiled { request, profile: &profile })
                } else {
                    return Err(CollectionStop::SourceChanged.error());
                }
            }
            _ => telemetry.telemetry_source(TelemetryRequest::Ordinary(request)),
        }?;
        Ok(culprit_read::with_declared_rights(source, registration.rights_for(request)))
    }
}

/// The script answers with an empty line. Without a script there is nothing to wait for.
async fn say_and_wait(word: &str, value: &Value) {
    println!("{word} {value}");
    assert!(answered(std::io::BufReader::new(std::io::stdin())).await, "the script is gone");
}

/// Wait for a line without holding the thread of the test. A closed source has no statement on the server any more, but a task
/// in the background still has to end its session there, and the script answers only after that.
async fn answered(mut script: impl BufRead + Send + 'static) -> bool {
    tokio::task::spawn_blocking(move || script.read_line(&mut String::new()).unwrap() > 0).await.unwrap()
}

#[tokio::test]
async fn a_session_can_end_while_the_script_is_awaited() {
    /// Answers once the task in the background has had its turn.
    struct Script(std::sync::mpsc::Receiver<()>);
    impl std::io::Read for Script {
        fn read(&mut self, line: &mut [u8]) -> std::io::Result<usize> {
            let ended = self.0.recv_timeout(std::time::Duration::from_secs(10));
            ended.expect("the session never ended, because waiting for the script held the thread");
            line[0] = b'\n';
            Ok(1)
        }
    }
    let (ended, script) = std::sync::mpsc::channel();
    tokio::spawn(async move { ended.send(()).unwrap() });
    assert!(answered(std::io::BufReader::new(Script(script))).await);
}

/// The databases, servers or nodes at this address that the read fits.
async fn subjects(settings: &Settings, recipe: &RecipeDescriptor) -> Result<Vec<CollectionSubject>> {
    let provider = provider(&settings.connection())?;
    let mut subjects = Vec::new();
    for subject in &recipe.subjects {
        match *subject {
            RecipeSubject::Database | RecipeSubject::DatabaseWhenAsked => subjects.push(CollectionSubject::Database),
            RecipeSubject::Shared(kind) => {
                let request = ResourceDiscoveryRequest { kind, budget: settings.budget.clone() };
                let found = provider.telemetry()?.telemetry_resources(&request).await?;
                subjects.extend(found.into_iter().map(|one| CollectionSubject::Shared { resource: one.identity }));
            }
        }
    }
    Ok(subjects)
}

/// What a finished read says about each of its sources. One with pages knows it only at the end.
fn sources(description: &CollectionDescription, completion: Option<SourceCompletion>) -> Vec<StateSourceCoverage> {
    if let Some(SourceCompletion::Snapshot { snapshot, .. }) = completion {
        return snapshot.sources;
    }
    match &description.observation {
        SourceObservation::Snapshot { snapshot, .. } => snapshot.sources.clone(),
        SourceObservation::Activity { snapshot, .. } => vec![snapshot.coverage.clone()],
        _ => vec![],
    }
}

/// How a question about a blocked session ended, and the parts that it says it lacks.
fn question(description: &CollectionDescription) -> Option<(BlockingClosureStatus, &[MissingPart])> {
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &description.observation
    else {
        return None;
    };
    Some((result.closure.status, &result.chain.missing))
}

/// Whether a source lacks rows and nothing says why.
///
/// A question about a blocked session never claims to have seen everybody, so its answer is always a part. If it went to its
/// end, that mark alone hides nothing: what it lacks stands in its own list. One that was cut or failed has to say so.
fn lacks_rows_in_silence(source: &StateSourceCoverage, question: Option<BlockingClosureStatus>) -> bool {
    let is_only_the_mark = question == Some(BlockingClosureStatus::Observed) && source.state == SourceState::Partial;
    source.lacks_rows_without_a_reason() && !is_only_the_mark
}

#[test]
fn only_a_question_that_went_to_its_end_may_be_partial_without_a_word() {
    let part = StateSourceCoverage::observed("blocking".into(), 3, false);
    assert!(lacks_rows_in_silence(&part, None));
    assert!(!lacks_rows_in_silence(&part, Some(BlockingClosureStatus::Observed)));
    for cut in [BlockingClosureStatus::NotRead, BlockingClosureStatus::LookupLimit] {
        assert!(lacks_rows_in_silence(&part, Some(cut)), "{cut:?}");
    }
    let failed = StateSourceCoverage { state: SourceState::Unavailable, records: 0, ..part };
    assert!(lacks_rows_in_silence(&failed, Some(BlockingClosureStatus::Observed)));
}

/// What came back, and the error if there is one. A read that stopped or failed has no cost, so the script has to know it.
async fn answer(
    source: &mut Box<TelemetrySource>,
    request: &CollectionRequest,
    records: &PathBuf,
) -> (Value, Option<Error>) {
    let mut file = std::io::BufWriter::new(std::fs::File::create(records).unwrap());
    let (mut rows, mut stopped) = (0, None);
    let read = async {
        let description = source.describe().await?;
        'streams: for stream in request.collection().streams() {
            let mut cursor = None;
            loop {
                match source.read_page(*stream, cursor.as_deref()).await? {
                    CollectionRead::Page { records, next_cursor } => {
                        for record in &records {
                            writeln!(file, "{}", serde_json::to_string(record).unwrap()).unwrap();
                        }
                        rows += records.len();
                        cursor = next_cursor;
                        if cursor.is_none() {
                            break;
                        }
                    }
                    CollectionRead::Stopped(stop) => {
                        stopped = Some(stop);
                        break 'streams;
                    }
                }
            }
        }
        let completion = if stopped.is_none() { Some(source.finish().await?) } else { None };
        if completion == Some(SourceCompletion::Changed) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let (status, missing) = question(&description).unzip();
        let sources = sources(&description, completion);
        let silent = sources.iter().filter(|source| lacks_rows_in_silence(source, status));
        let unexplained: Vec<_> = silent.map(|source| source.source.clone()).collect();
        Ok::<_, Error>([
            ("unexplained", json!(unexplained)),
            ("missing", json!(missing.unwrap_or_default())),
            ("sources", json!(sources)),
        ])
    }
    .await;
    file.flush().unwrap();
    let (queries, shutdown) = (source.query_count(), source.close().await);
    let mut value = json!({"queries": queries, "rows": rows, "stopped": stopped, "settled": format!("{shutdown:?}")});
    match read {
        Ok(told) => told.into_iter().for_each(|(name, part)| value[name] = part),
        Err(error) => {
            value["error"] = refused(&error);
            return (value, Some(error));
        }
    }
    (value, None)
}

/// The message alone is the same for many refusals. The diagnostic has the line of code that refused.
fn refused(error: &Error) -> Value {
    json!({"message": error.message, "hint": error.hint, "detail": error.detail, "diagnostic": error.diagnostic()})
}

fn needs_another_release(error: Option<&Error>) -> bool {
    let refusal = error.and_then(Error::diagnostic).and_then(|found| found.refusal.as_ref());
    matches!(refusal, Some(SourceRefusal::UnapprovedRelease { .. }))
}

#[tokio::test]
#[ignore = "sent by a measuring script to its own disposable server"]
async fn every_chosen_read_is_sent_as_the_collector_sends_it() {
    let settings = Settings::from_environment();
    let registration = registration(settings.engine.clone()).unwrap();
    let recipes = registration.telemetry_recipes();
    let known: BTreeSet<_> = recipes.iter().map(|recipe| recipe.id.clone()).collect();
    assert!(settings.reads.is_subset(&known), "the engine has no such read: {:?}", settings.reads.difference(&known));
    for recipe in recipes.iter().filter(|recipe| settings.reads.contains(&recipe.id)) {
        let selection = settings.selection(recipe).filter(|_| !Way::of(recipe).needs_a_case(recipe));
        if selection.is_none() && settings.case_polls == 0 {
            println!("SKIP {}", json!({"read": recipe.id, "why": "only an open case says what it is about"}));
            continue;
        }
        let subjects = subjects(&settings, recipe).await.unwrap();
        assert!(!subjects.is_empty(), "{} fits nothing at this address", recipe.id);
        for subject in subjects {
            let (selection, scope) = match &selection {
                Some(selection) => (selection.clone(), None),
                None => {
                    let provider = provider(&settings.connection()).unwrap();
                    let openers = registration.questions().openers_of(&recipe.id);
                    let openers = recipes.iter().filter(|recipe| openers.contains(recipe.id.as_str()));
                    let open = |way: Way, recipe: &RecipeDescriptor, request: &CollectionRequest| {
                        way.open(&registration, provider.as_ref(), recipe, request, None)
                    };
                    let asked = open_case::question(&settings, recipe, openers, &subject, open);
                    let asked = Box::pin(asked).await.unwrap();
                    (asked.selection, Some(asked.scope))
                }
            };
            let budget = settings.budget.intersection(&recipe.budget);
            let request = CollectionRequest { subject, selection, budget };
            let (mut way, mut round) = (Way::of(recipe), 0);
            while round < settings.rounds {
                let named = json!({"read": recipe.id, "whole_server": request.subject != CollectionSubject::Database, "round": round});
                say_and_wait("READY", &named).await;
                // The collector's next read comes minutes later, on a connection of its own.
                let provider = provider(&settings.connection()).unwrap();
                let started = Instant::now();
                let (mut told, error) =
                    match way.open(&registration, provider.as_ref(), recipe, &request, scope.as_ref()) {
                        Ok(mut source) => Box::pin(answer(&mut source, &request, &settings.records)).await,
                        Err(error) => (json!({"error": refused(&error)}), Some(error)),
                    };
                if way == Way::Approved && needs_another_release(error.as_ref()) {
                    // Nothing was read yet. The script starts to count anew with the next READY.
                    way = Way::WithoutApprovalForThisRelease;
                    continue;
                }
                told["way"] = json!(way);
                told["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
                drop(provider);
                say_and_wait("COST", &json!({"read": recipe.id, "round": round, "answer": told})).await;
                round += 1;
            }
        }
    }
}
