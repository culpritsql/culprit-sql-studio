//! Send every declared read through its installed source, for `dev/measure_investigations.py`. The script owns
//! the server, brings it to a size and reads what each read cost from the server's own events. This test only sends the
//! reads, marks where each one starts and ends, and prints what it got back.

use super::*;
use crate::mssql::{EngineFact, selections as binding, telemetry::MssqlDiagnosticFocus};
use culprit_model::{
    ActivityScopeBasis,
    error::{DeclaredRight, Error},
    identity::{SharedResourceIdentity, SharedResourceKind},
    wait_resources::WaitResourceKind,
};
use culprit_mssql::catalog::reads::table_memory::TableMemory;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    focused_recipe::MssqlFocusedRecipeKind as Focused,
    plan_cache::runtime::CachedStatementLocator,
    request_work::{original::MssqlCurrentRequestPlan, participant::MssqlRequestFocus},
    source_read::{
        MssqlQuestion,
        current_work::CurrentWorkSelection,
        named_statement::fixture::{asked_after_answer, held_by},
    },
};
use culprit_mssql_provider::{capture_recipes::DECLARED, native_test_support::read};
use culprit_protocol::{
    NativeReadContext, RecipePurpose, SourcePartition,
    connection::{AuthKind, ConnectionSpec},
};
use serde_json::{Value, json};
use std::time::Instant;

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

fn missing(what: &str) -> Error {
    Error::invalid(what)
}

fn declared() -> Vec<RecipeDescriptor> {
    crate::mssql::recipes::declarations()
}

#[test]
#[ignore = "asked by dev/measure_investigations.py"]
fn declared_reads() {
    for recipe in declared() {
        let kind = if recipe.purpose == RecipePurpose::Investigation { "INVESTIGATION" } else { "BASELINE" };
        println!("{kind} {}", recipe.id);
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
    let server = Box::pin(this_server(&settings)).await.unwrap();
    for recipe in declared().into_iter().filter(|recipe| settings.0["reads"][&recipe.id] == true) {
        let rights = DECLARED.iter().find(|read| read.id == recipe.id).unwrap().rights;
        for round in 0..rounds {
            // A question about a request is asked about one that still runs, so each try looks for its own. The captures of
            // a try that ran out of time can't be used again.
            let mut asked = Err(missing("never tried"));
            for _ in 0..TRIES {
                let mut incident = OwnedCaptures::new(settings.provider("sa")).unwrap();
                asked = Box::pin(question(&mut incident, &recipe, &server, &settings)).await;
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
            let mut answer = Box::pin(answer(&reader, &asked, rights)).await;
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
async fn answer(provider: &MssqlBinding, request: &CollectionRequest, rights: &'static [DeclaredRight]) -> Value {
    let mut source = match provider.telemetry_source(TelemetryRequest::Ordinary(request)) {
        Ok(source) => culprit_read::with_declared_rights(source, rights),
        Err(error) => return json!({"error": {"code": error.code, "message": error.message}}),
    };
    let mut rows = 0;
    let read = async {
        let description = source.describe().await?;
        let mut stopped = None;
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
        Ok::<_, Error>((description, stopped))
    }
    .await;
    let queries = source.query_count();
    let metrics = source.read_metrics();
    let shutdown = source.close().await;
    let mut value = json!({"queries": queries, "metrics": metrics, "rows": rows, "settled": format!("{shutdown:?}")});
    match read {
        Ok((description, stopped)) => {
            value["stopped"] = json!(stopped);
            value["sources"] = json!(description.observation.snapshot().map(|snapshot| &snapshot.sources));
            value["activity"] = json!(description.observation.activity().map(|activity| &activity.coverage));
        }
        Err(error) => {
            let pressure = error.diagnostic().and_then(|diagnostic| diagnostic.pressure.clone());
            value["error"] = json!({"code": error.code, "message": error.message, "hint": error.hint, "detail": error.detail, "pressure": pressure});
        }
    }
    value
}

type Question = (CollectionSubject, CollectionSelection);

/// A busy server can miss an activity capture that a question starts from.
const TRIES: usize = 10;

/// The server and its own partition. That of a database is another one. Both stay the same while the server runs.
struct ThisServer {
    resource: SharedResourceIdentity,
    partition: SourcePartition,
}

async fn this_server(settings: &Settings) -> Result<ThisServer> {
    let cancellation = CancellationToken::new();
    let activity = CollectionSelection::plain_activity;
    let mut last = missing("never tried");
    for _ in 0..TRIES {
        let mut captures = OwnedCaptures::new(settings.provider("sa"))?;
        let found = async {
            let database = Box::pin(captures.capture(activity(), &cancellation)).await?;
            let resource = match database.activity_context()?.partition {
                SourcePartition::InstanceLocal { member: Some(member), .. }
                    if member.kind == SharedResourceKind::Instance =>
                {
                    member
                }
                _ => return Err(missing("not a server of its own")),
            };
            let subject = CollectionSubject::Shared { resource: resource.clone() };
            let whole = Box::pin(captures.capture_on_subject(activity(), subject, &cancellation)).await?;
            Ok(ThisServer { resource, partition: whole.activity_context()?.partition })
        };
        match Box::pin(found).await {
            Ok(server) => return Ok(server),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// The incident that a read looks into, taken from an activity capture as the collector does.
async fn question(
    captures: &mut OwnedCaptures,
    recipe: &RecipeDescriptor,
    server: &ThisServer,
    settings: &Settings,
) -> Result<Question> {
    let cancellation = CancellationToken::new();
    // A server of its own answers about its jobs as a whole. Only a cloud database is asked by itself.
    let shared = recipe.id == "mssql.agent-jobs"
        || !recipe.subjects.iter().any(|subject| subject.accepts(&CollectionSubject::Database));
    let subject = match shared {
        true => CollectionSubject::Shared { resource: server.resource.clone() },
        false => CollectionSubject::Database,
    };
    // These ask about the database or the server, whatever runs there now.
    if let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = &recipe.selector
        && *dataset != SnapshotDataset::RetainedPlans
    {
        return Ok((subject, CollectionSelection::plain_snapshot(*dataset)));
    }
    let window = |edge: usize| match settings.0["window"][edge].as_str() {
        Some(time) => Ok(time.to_owned()),
        None => Err(missing("Query Store has no finished interval yet")),
    };
    // A schedule asks these again and again.
    match &recipe.selector {
        RecipeSelector::Collection(TelemetryCollection::Activity) => {
            return Ok((subject, CollectionSelection::plain_activity()));
        }
        RecipeSelector::Collection(TelemetryCollection::QueryHistory) => {
            return Ok((subject, CollectionSelection::QueryHistory { from: window(0)?, until: window(1)? }));
        }
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
            return Ok((
                subject,
                CollectionSelection::DeadlockHistory { from: window(0)?, until: window(1)?, after: None },
            ));
        }
        _ => {}
    }
    let activity = Box::pin(captures.capture(CollectionSelection::plain_activity(), &cancellation)).await?;
    let context = activity.activity_context()?;
    let target = |name: &str| {
        let target = &settings.0["targets"][name];
        if target.is_null() { Err(missing("this server has no such object")) } else { Ok(target.clone()) }
    };
    let dataset = |dataset| SnapshotDataset::Native(NativeDataset::Mssql(dataset));
    let selection = match &recipe.selector {
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory) => {
            return Err(missing("only a managed instance has this history"));
        }
        selector if *selector == SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector() => {
            Box::pin(worker_question(captures, &activity, &context)).await?
        }
        selector if *selector == SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile).selector() => {
            Box::pin(followup(captures, &activity, MssqlQuestion::CurrentExecutionProfile)).await?
        }
        selector if *selector == SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions).selector() => {
            statement_question(&activity, settings)?
        }
        selector if *selector == SourceReadQuestion::ReadableSecondaryRecovery.selector() => {
            return Err(missing("this server has no readable secondary"));
        }
        // The collector asks this about the plan of one request.
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)) => {
            Box::pin(followup(captures, &activity, MssqlQuestion::RelationalInputContext)).await?
        }
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            CollectionSelection::focused_blocking(request(&activity, |focus| {
                focus.original.waiting_on_lock == Some(true)
            })?)
        }
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
            CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, running(&activity)?)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)) => match kind {
            Focused::BlockingStatements => blocking_statements(&activity)?,
            Focused::RequestMemory => CollectionSelection::focused_request_snapshot(
                dataset(MssqlDataset::CurrentRequestMemory),
                request(&activity, |focus| focus.is_request_memory_focus())?,
            ),
            Focused::CompilationAdmission => {
                let focus = request(&activity, |focus| focus.is_compilation_admission_focus())?;
                let dataset = dataset(MssqlDataset::CompilerAdmission);
                match shared {
                    true => CollectionSelection::shared_request_snapshot(dataset, focus, server.partition.clone()),
                    false => CollectionSelection::focused_request_snapshot(dataset, focus),
                }
            }
            Focused::PageWait => {
                let focus = page_wait(&activity, shared)?;
                let dataset = dataset(MssqlDataset::PageWaitTargets);
                match shared {
                    true => CollectionSelection::shared_wait_snapshot(dataset, focus, server.partition.clone()),
                    false => CollectionSelection::focused_wait_snapshot(dataset, focus),
                }
            }
            Focused::PageWaitTasks => page_tasks(&activity, &context)?,
            Focused::PageWaitWriters => {
                let waiter = page_wait(&activity, false)?;
                let selection =
                    CollectionSelection::focused_wait_snapshot(dataset(MssqlDataset::PageWaitTargets), waiter);
                let page = Box::pin(captures.capture(selection, &cancellation)).await?;
                let [record] = page.records.as_slice() else { return Err(missing("the page wait has ended")) };
                let reference = page.reference(0)?;
                let plan = activity.with_activity_frame(|frame| {
                    plan_from_later_row(page.source()?, &record.record, &reference, frame)
                })?;
                let DiagnosticFocusPlan::Ready(focus) = plan else { return Err(missing("no writer of this page")) };
                focus.activity_selection().ok_or_else(|| missing("no question about writers"))?
            }
            Focused::PageTaskHolders => {
                let pages = Box::pin(captures.capture(page_tasks(&activity, &context)?, &cancellation)).await?;
                let mut selected = None;
                for (ordinal, record) in pages.records.iter().enumerate() {
                    let reference = pages.reference(ordinal)?;
                    let plan = activity.with_activity_frame(|frame| {
                        plan_from_later_row(pages.source()?, &record.record, &reference, frame)
                    })?;
                    if let DiagnosticFocusPlan::Ready(focus) = plan {
                        selected = focus.activity_selection();
                        break;
                    }
                }
                selected.ok_or_else(|| missing("no waiting task names the holder of its page"))?
            }
            Focused::TableMemory => binding::about::<TableMemory>(serde_json::from_value(target("table")?).unwrap()),
            Focused::ColumnstoreRowgroups => binding::columnstore_rowgroups_selection(Box::new(
                serde_json::from_value(target("rowgroups")?).unwrap(),
            )),
            Focused::FullTextPopulations => binding::full_text_populations_selection(Box::new(
                serde_json::from_value(target("full_text")?).unwrap(),
            )),
            Focused::CacheEntryMemory => return Err(missing("only an Azure SQL database answers this")),
        },
        _ => return Err(missing("no incident of this server asks this")),
    };
    Ok((subject, selection))
}

/// Waiter and observed owners, including the last batch of an idle holder when the poll recorded it.
fn blocking_statements(activity: &Captured) -> Result<CollectionSelection> {
    use culprit_protocol::activity::{AskedChain, ChainMember};
    let focus = request(activity, ActivityRequestFocus::is_blocking_focus)?;
    let held = |row: &ActivityObservation| {
        focus
            .original
            .wait
            .iter()
            .flat_map(|wait| &wait.owners)
            .any(|owner| owner.session().as_ref() == Some(&row.key.session))
    };
    let chain = AskedChain::of(activity.records.iter().filter_map(|record| {
        let TelemetryRecord::Activity(row) = &record.record else { return None };
        (row.key != focus.original.key && held(row)).then(|| ChainMember::of(row.as_ref()))
    }));
    DiagnosticFocus::own(MssqlDiagnosticFocus::BlockingStatements { focus: Box::new(focus), chain })
        .activity_selection()
        .ok_or_else(|| missing("no request for the statements of this chain"))
}

/// The first request of this database that a question fits, from the end: the incident's own come last.
fn request(activity: &Captured, fits: impl Fn(&ActivityRequestFocus) -> bool) -> Result<ActivityRequestFocus> {
    let source = activity.source()?;
    let native = source.observation.activity().ok_or_else(|| missing("no activity"))?;
    let context = activity.activity_context()?;
    for (ordinal, record) in activity.records.iter().enumerate().rev() {
        let TelemetryRecord::Activity(row) = &record.record else { continue };
        if row.scope != ActivityScopeBasis::RequestDatabase {
            continue;
        }
        let focus = ActivityRequestFocus {
            partition: context.partition.clone(),
            target: context.target.clone(),
            source: source.source.clone(),
            database_writable: context.database_writable,
            parent: activity.reference(ordinal)?,
            epoch: native.epoch.clone().ok_or_else(|| missing("no start time of the server"))?,
            original_observed_at: native.at.clone(),
            statement_identity: row.statement_identity.clone(),
            original: row.as_ref().clone(),
        };
        if focus.is_valid() && fits(&focus) {
            return Ok(focus);
        }
    }
    Err(missing("no request is in this state now"))
}

/// The request with the most work behind it: the parallel one, if there is one.
fn running(activity: &Captured) -> Result<ActivityRequestFocus> {
    let of = |application| request_of(activity, Some(application));
    of("measured parallel").or_else(|_| of("measured work")).or_else(|_| request_of(activity, None))
}

fn request_of(activity: &Captured, application: Option<&str>) -> Result<ActivityRequestFocus> {
    request(activity, |focus| {
        let client = focus.original.client.as_ref().and_then(|client| client.application.as_deref());
        focus.is_current_request_work_focus() && (application.is_none() || client == application)
    })
}

fn page_wait(activity: &Captured, tempdb: bool) -> Result<ActivityWaitFocus> {
    let page = |focus: &ActivityRequestFocus| {
        focus.original.wait.as_ref().and_then(|wait| {
            let is_page = |kind| matches!(kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo);
            wait.identified_resources
                .iter()
                .find(|resource| is_page(resource.kind) && (resource.native.id.starts_with("2:") == tempdb))
                .cloned()
        })
    };
    let participant = request(activity, |focus| page(focus).is_some())?;
    let resource = page(&participant).ok_or_else(|| missing("no page"))?;
    Ok(ActivityWaitFocus { participant, resource })
}

fn page_tasks(activity: &Captured, context: &NativeReadContext) -> Result<CollectionSelection> {
    let requests = activity.with_activity_frame(MssqlDiagnosticFocus::page_wait_task_requests)?;
    if requests.is_empty() {
        return Err(missing("no request waits for a page"));
    }
    Ok(binding::page_wait_tasks_selection(activity.capture_ref()?, Box::new(context.clone()), requests.longest_waits()))
}

/// The queue for workers is short-lived, so its question starts from the activity capture instead.
async fn worker_question(
    _: &mut OwnedCaptures,
    activity: &Captured,
    context: &NativeReadContext,
) -> Result<CollectionSelection> {
    let question = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    let focus = SourceReadFocus {
        basis: Box::new(activity.reference(0)?),
        target: context.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue),
    };
    let execution = SourceReadExecutionScope::from_context(question, context)?;
    Ok(CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) })
}

/// As many statements as one question names. The script chose those with the largest plans, and whose they are changes
/// nothing for the server.
fn statement_question(activity: &Captured, settings: &Settings) -> Result<CollectionSelection> {
    let chosen = settings.0["statements"].clone();
    let chosen: Vec<CachedStatementLocator> = serde_json::from_value(chosen).map_err(|_| missing("no statement"))?;
    let statements = chosen.into_iter().map(|locator| held_by("1", locator)).collect();
    // A capture of the plan cache doesn't say whether the database is writable, and a question has to know that. The poll does.
    let (question, context) =
        (SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions), activity.activity_context()?);
    let focus = SourceReadFocus {
        basis: Box::new(activity.reference(0)?),
        target: context.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::Mssql(asked_after_answer(statements)),
    };
    let execution = SourceReadExecutionScope::from_context(question, &context)?;
    Ok(CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) })
}

/// What the collector asks next about a request whose work it has read. SQL Server knows the plan of a statement only after
/// its first complete run, so this looks for a request whose statement has one behind it.
async fn followup(
    captures: &mut OwnedCaptures,
    activity: &Captured,
    question: MssqlQuestion,
) -> Result<CollectionSelection> {
    let mut last = missing("no request runs now");
    for application in ["measured parallel", "measured work", "measured pages"] {
        let asked = match request_of(activity, Some(application)) {
            Ok(asked) => asked,
            Err(_) => continue,
        };
        match Box::pin(followup_about(captures, activity, question, asked)).await {
            Ok(selection) => return Ok(selection),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn followup_about(
    captures: &mut OwnedCaptures,
    activity: &Captured,
    question: MssqlQuestion,
    asked: ActivityRequestFocus,
) -> Result<CollectionSelection> {
    let selection = CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, asked.clone());
    let work = Box::pin(captures.capture(selection, &CancellationToken::new())).await?;
    let reference = work.reference(0)?;
    let Some((snapshot, result)) = work.source()?.observation.current_request_work_result() else {
        return Err(missing("no work of a request"));
    };
    let TelemetryRecord::Operational(row) = &work.records[0].record else { return Err(missing("no work")) };
    let point = match row.body.engine_fact() {
        Some(EngineFact::Mssql(fact)) => fact.current_request_work(),
        _ => None,
    };
    let point = point.ok_or_else(|| missing("no work of this request"))?;
    let selected = match result.found(snapshot)? {
        Some(_) => CurrentWorkSelection::from_plan(question, &snapshot.observed_until, &point.work.current_plan)?,
        None => None,
    };
    let selected = selected.ok_or_else(|| {
        let plan = match &point.work.current_plan {
            MssqlCurrentRequestPlan::Observed { .. } => "observed".to_owned(),
            other => format!("{other:?}"),
        };
        missing(&format!(
            "the work of this request leaves its plan open: {plan}, {:?}, {:?}, {:?}",
            snapshot.coverage_state(),
            result.binding,
            result.membership
        ))
    })?;
    let prerequisite = MssqlPrerequisite::from_selected_work(&reference, &asked, selected);
    let question = SourceReadQuestion::Mssql(question);
    let focus = SourceReadFocus {
        basis: Box::new(asked.parent.clone()),
        target: asked.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::Mssql(prerequisite),
    };
    let execution = SourceReadExecutionScope::from_context(question, &activity.activity_context()?)?;
    Ok(CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) })
}
