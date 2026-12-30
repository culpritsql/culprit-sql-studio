//! Sends the reads of one engine to a server that a measuring script owns, for `dev/read_cost.py`. The script brings the
//! server to a size and asks the server itself what each read cost. So this test names no engine and measures nothing but
//! time. It says READY before each read and COST after it, and each time it waits until the script has noted its numbers.
use super::*;
use culprit_core::telemetry::{
    CollectionRead, CollectionRequest, CollectionSelection, RecipeDescriptor, RecipeSelector, TelemetryCollection,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, ResourceDiscoveryRequest, recipes::RecipeSubject};
use culprit_provider_roster::TelemetryRequest;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, io::BufRead, time::Instant};

/// What the script passes. The password comes in a variable of its own.
#[derive(Deserialize)]
struct Settings {
    engine: EngineId,
    port: u16,
    database: String,
    user: String,
    options: std::collections::BTreeMap<String, String>,
    reads: BTreeSet<String>,
    rounds: u32,
    budget: CollectionBudget,
    /// The time that a read of a history asks for.
    from: String,
    until: String,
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
            RecipeSubject::Database => subjects.push(CollectionSubject::Database),
            RecipeSubject::Shared(kind) => {
                let request = ResourceDiscoveryRequest { kind, budget: settings.budget.clone() };
                let found = provider.telemetry()?.telemetry_resources(&request).await?;
                subjects.extend(found.into_iter().map(|one| CollectionSubject::Shared { resource: one.identity }));
            }
        }
    }
    Ok(subjects)
}

/// What came back. A read that stopped or failed has no cost, so the script has to know it.
async fn answer(provider: &dyn Provider, request: &CollectionRequest) -> Value {
    let opened =
        provider.telemetry().and_then(|telemetry| telemetry.telemetry_source(TelemetryRequest::Ordinary(request)));
    let mut source = match opened {
        Ok(source) => source,
        Err(error) => return json!({"error": error.message}),
    };
    let (mut rows, mut stopped) = (0, None);
    let read = async {
        let description = source.describe().await?;
        'streams: for stream in request.collection().streams() {
            let mut cursor = None;
            loop {
                match source.read_page(*stream, cursor.as_deref()).await? {
                    CollectionRead::Page { records, next_cursor } => {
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
        if stopped.is_none() {
            source.finish().await?;
        }
        Ok::<_, Error>(description)
    }
    .await;
    let (queries, shutdown) = (source.query_count(), source.close().await);
    let mut value = json!({"queries": queries, "rows": rows, "stopped": stopped, "settled": format!("{shutdown:?}")});
    match read {
        Ok(description) => {
            value["sources"] = json!(description.observation.snapshot().map(|snapshot| &snapshot.sources));
        }
        Err(error) => value["error"] = json!({"message": error.message, "detail": error.detail}),
    }
    value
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
        let Some(selection) = settings.selection(recipe) else {
            println!("SKIP {}", json!({"read": recipe.id, "why": "only an open case says what it is about"}));
            continue;
        };
        let subjects = subjects(&settings, recipe).await.unwrap();
        assert!(!subjects.is_empty(), "{} fits nothing at this address", recipe.id);
        for subject in subjects {
            let budget = settings.budget.intersection(&recipe.budget);
            let request = CollectionRequest { subject, selection: selection.clone(), budget };
            for round in 0..settings.rounds {
                let named = json!({"read": recipe.id, "whole_server": request.subject != CollectionSubject::Database, "round": round});
                say_and_wait("READY", &named).await;
                // The collector's next read comes minutes later, on a connection of its own.
                let provider = provider(&settings.connection()).unwrap();
                let started = Instant::now();
                let mut answer = Box::pin(answer(provider.as_ref(), &request)).await;
                answer["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
                drop(provider);
                say_and_wait("COST", &json!({"read": recipe.id, "round": round, "answer": answer})).await;
            }
        }
    }
}
