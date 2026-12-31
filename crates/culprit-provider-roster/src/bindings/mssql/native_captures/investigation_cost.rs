//! Send every declared read through its installed source, for `dev/measure_investigations.py`. The script owns
//! the server, brings it to a size and reads what each read cost from the server's own events. This test only sends the
//! reads, marks where each one starts and ends, and prints what it got back.

use super::{
    super::telemetry_routes::blocking,
    questions::{TRIES, missing, question, this_server},
    *,
};
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::error::{DeclaredRight, Error};
use culprit_mssql::{
    SqlServerVersion,
    capture_recipes::releases,
    platform::ENGINE_EDITION_ENTERPRISE,
    request_work::{
        compiler::focus::CompilerEvidence as _, execution_profile::MssqlExecutionProfiles,
        original::MssqlCurrentRequestPlan, page_waits::busy_page::PageContent,
    },
    test_support::recorded::PolledIn,
};
use culprit_mssql_provider::{
    capture_recipes::{CaptureRead, DECLARED},
    native_test_support::read,
};
use culprit_protocol::{
    ActivityWaitOwner, RecipePurpose,
    connection::{AuthKind, ConnectionSpec},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

/// What the script passes. Passwords come only through the environment of this process.
struct Settings(Value);

impl Settings {
    fn from_environment() -> Self {
        let text = std::env::var("CULPRIT_INVESTIGATION_COST").expect("the settings of the measuring script");
        Self(serde_json::from_str(&text).unwrap())
    }
    fn text(&self, name: &str) -> &str {
        self.0[name].as_str().unwrap_or_else(|| panic!("the script passes {name}"))
    }
    /// The image is a Developer edition, which calls itself Enterprise.
    fn release(&self) -> SqlServerVersion {
        let major = self.0["release"].as_u64().expect("the script passes the major version") as u32;
        SqlServerVersion::from_native(ENGINE_EDITION_ENTERPRISE, major).unwrap()
    }
    fn provider(&self, login: &str) -> MssqlProvider {
        let password = std::env::var(format!("CULPRIT_COST_{}_PASSWORD", login.to_uppercase())).unwrap();
        let options = [("encrypt", "false"), ("trustServerCertificate", "true")];
        MssqlProvider::new(&ConnectionSpec {
            engine: Some(culprit_portable_roster::engine_ids::MSSQL),
            host: "127.0.0.1".into(),
            port: Some(self.0["port"].as_u64().unwrap() as u16),
            database: Some(self.text("database").into()),
            user: Some(login.into()),
            auth: AuthKind::PASSWORD,
            environment: culprit_model::Environment::Development,
            options: options.into_iter().map(|(name, value)| (name.to_owned(), value.to_owned())).collect(),
            ssh: None,
            transport: None,
            bundled_rds_ca_options: Default::default(),
            password: Some(password.into()),
            token: None,
        })
        .unwrap()
    }
}

fn declared() -> Vec<RecipeDescriptor> {
    crate::mssql::recipes::declarations()
}

fn declared_read(recipe: &RecipeDescriptor) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == recipe.id).unwrap()
}

#[test]
#[ignore = "asked by dev/measure_investigations.py"]
fn declared_reads() {
    for recipe in declared() {
        let kind = if recipe.purpose.serves(RecipePurpose::Investigation) { "INVESTIGATION" } else { "BASELINE" };
        println!("{kind} {} {}", recipe.id, declared_read(&recipe).fingerprint());
    }
}

#[tokio::test]
#[ignore = "sent by dev/measure_investigations.py to its own disposable SQL Server"]
async fn every_declared_read_is_sent_through_its_installed_source() {
    let settings = Settings::from_environment();
    let login = settings.text("login");
    let marks = settings.provider("marker");
    let reader = MssqlBinding::bind(settings.provider(login));
    let rounds = settings.0["rounds"].as_u64().unwrap();
    let server = Box::pin(this_server(|| settings.provider("sa"))).await.unwrap();
    // An older release can be measured too, without an approval.
    let approves = releases::is_approved(settings.release());
    let polled = if settings.0["polled"] == "server" { PolledIn::Server } else { PolledIn::Database };
    for recipe in declared().into_iter().filter(|recipe| settings.0["reads"][&recipe.id] == true) {
        let rights = declared_read(&recipe).rights.named;
        for round in 0..rounds {
            // A question about a request is asked about one that still runs, so each try looks for its own. The captures of
            // a try that ran out of time can't be used again.
            let mut asked = Err(missing("never tried"));
            for _ in 0..TRIES {
                let mut incident = OwnedCaptures::new(settings.provider("sa")).unwrap();
                asked = Box::pin(question(&mut incident, &recipe, Some(&server), polled, &settings.0)).await;
                if asked.is_ok() {
                    break;
                }
            }
            let asked = match asked {
                Ok((subject, selection)) => CollectionRequest {
                    subject,
                    selection,
                    budget: serde_json::from_value::<CollectionBudget>(settings.0["budget"].clone())
                        .unwrap()
                        .intersection(&recipe.budget),
                },
                Err(error) => {
                    report(&recipe.id, round, json!({"not_asked": error.message}));
                    continue;
                }
            };
            let mark = |edge: &str| format!("SELECT /* culprit cost {edge} {} {round} */ 1 AS mark", recipe.id);
            read(&marks, &mark("start")).await.unwrap();
            let started = Instant::now();
            let mut answer = Box::pin(answer(&reader, &asked, rights, approves)).await;
            // The server doesn't count how long a statement waits for a worker.
            answer["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
            read(&marks, &mark("end")).await.unwrap();
            report(&recipe.id, round, answer);
        }
    }
}

fn report(id: &str, round: u64, answer: Value) {
    println!("COST {}", json!({"read": id, "round": round, "answer": answer}));
}

/// Workspace adds the declared right to a refusal in the same way.
async fn answer(
    provider: &MssqlBinding,
    request: &CollectionRequest,
    rights: &'static [DeclaredRight],
    approves: bool,
) -> Value {
    // A read that the collector approved keeps its session after a statement that ran out of time, and asks the rest on it.
    let approved = approves.then(|| blocking::admission(request)).flatten();
    let opened = match &approved {
        Some(profile) => TelemetryRequest::Profiled { request, profile },
        None => TelemetryRequest::Ordinary(request),
    };
    let mut source = match provider.telemetry_source(opened) {
        Ok(source) => culprit_read::with_declared_rights(source, rights),
        Err(error) => return json!({"error": {"code": error.code, "message": error.message}}),
    };
    let (mut rows, mut found, mut sessions) = (0, BTreeMap::new(), Vec::new());
    let read = async {
        let description = source.describe().await?;
        let mut stopped = None;
        'streams: for stream in request.collection().streams() {
            let mut cursor = None;
            loop {
                match source.read_page(*stream, cursor.as_deref()).await? {
                    CollectionRead::Page { records, next_cursor } => {
                        rows += records.len();
                        records.iter().for_each(|record| count(record, &mut found));
                        sessions.extend(records.into_iter().filter_map(|record| match record {
                            TelemetryRecord::Activity(row) => Some(row),
                            _ => None,
                        }));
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
        Ok::<_, Error>((description, stopped))
    }
    .await;
    let queries = source.query_count();
    let metrics = source.read_metrics();
    let shutdown = source.close().await;
    let mut value = json!({"queries": queries, "metrics": metrics, "rows": rows, "found": found, "settled": format!("{shutdown:?}")});
    match read {
        Ok((description, stopped)) => {
            value["stopped"] = json!(stopped);
            value["sources"] = json!(description.observation.snapshot().map(|snapshot| &snapshot.sources));
            value["activity"] = json!(description.observation.activity().map(|activity| &activity.coverage));
            value["cut_off"] = json!(description.observation.activity().and_then(|activity| activity.cut_off()));
            value["chains_begin_with"] = json!(chains_begin_with(&sessions));
            // Without a row, or with fewer of them, these say why.
            value["chain"] = json!(description.observation.focused_blocking_result().map(
                |(_, found)| json!({"request": found.binding, "at_the_end": found.request_end, "missing": found.chain.missing,
                    "sessions_left_out": found.closure.missing}),
            ));
        }
        Err(error) => {
            let pressure = error.diagnostic().and_then(|diagnostic| diagnostic.pressure.clone());
            value["error"] = json!({"code": error.code, "message": error.message, "hint": error.hint, "detail": error.detail, "pressure": pressure});
        }
    }
    value
}

/// What a row says about the trouble that the script planted, where the number of rows doesn't say it. Of several numbers of
/// the same kind the largest counts, and pages are counted by the database that they belong to.
fn count(record: &TelemetryRecord, found: &mut BTreeMap<String, u64>) {
    let TelemetryRecord::Operational(row) = record else { return };
    let mut at_least = |name: &str, number: u64| {
        let most = found.entry(name.to_owned()).or_default();
        *most = number.max(*most);
    };
    if let Ok(gateway) = row.compiler_gateway_facts() {
        return at_least("waiting", gateway.waiting_compilers);
    }
    let Some(EngineFact::Mssql(fact)) = row.body.engine_fact() else { return };
    match fact {
        MssqlFact::CurrentRequestWork(point) => {
            at_least(
                "plans",
                u64::from(!matches!(point.work.current_plan, MssqlCurrentRequestPlan::Unavailable { .. })),
            );
        }
        MssqlFact::MssqlCurrentExecutionProfile(point) => {
            at_least("tasks", point.workers.points().map_or(0, |(_, after)| after.tasks.len() as u64));
            if let MssqlExecutionProfiles::Observed { rows, .. } = &point.profiles {
                at_least("operators", rows.len() as u64);
            }
        }
        MssqlFact::ExecutionGrant(grant) => {
            let waiting = grant.resource_observation.as_ref().and_then(|memory| memory.waiter_count);
            at_least("waiting", waiting.map_or(0, |count| count.get()));
        }
        MssqlFact::PageWait(wait) => {
            // The report says the same about the page, also if the wait was over before it was read.
            let content = match wait.content() {
                Some(PageContent::FreeSpace { kind, .. }) => format!("{kind:?}").to_lowercase(),
                Some(PageContent::TemporaryTables(_)) => "system table".to_owned(),
                Some(PageContent::Table(_)) => "table".to_owned(),
                Some(PageContent::Unknown) | None => "unknown".to_owned(),
            };
            let name = match &wait.observed_address {
                Some(page) => format!("{content} pages of database {}", page.database_id),
                None => "pages without an address".to_owned(),
            };
            *found.entry(name).or_default() += 1;
        }
        _ => {}
    }
}

/// The programs of those that hold somebody up and wait for nobody. An incident names them, however long the list is.
fn chains_begin_with(sessions: &[Box<ActivityObservation>]) -> BTreeSet<&str> {
    let owners = |row: &ActivityObservation| row.wait.iter().flat_map(|wait| wait.owners.clone()).collect::<Vec<_>>();
    let awaited: BTreeSet<_> = sessions.iter().flat_map(|row| owners(row)).collect();
    let holds = |row: &ActivityObservation| {
        awaited.iter().any(|owner| matches!(owner, ActivityWaitOwner::Session { id, .. } if *id == row.key.session.id))
    };
    let first = sessions.iter().filter(|row| owners(row).is_empty() && holds(row));
    first.filter_map(|row| row.client.as_ref()?.application.as_deref()).collect()
}
