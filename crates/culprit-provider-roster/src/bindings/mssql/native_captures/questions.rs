//! What a case asks each read, built from the captures that come before it, as the collector does. The trial of what a read
//! costs asks a real server in this way, and the test of the recorded servers asks those.
use super::*;
use crate::mssql::{EngineFact, MssqlFact, selections as binding, telemetry::MssqlDiagnosticFocus};
use culprit_model::{
    ActivityScopeBasis, ErrorCode, NativeIdentity, NativeQueryIdentity,
    error::Error,
    identity::{SharedResourceIdentity, SharedResourceKind},
    wait_resources::WaitResourceKind,
};
use culprit_mssql::{
    catalog::reads::{
        columnstore_rowgroups::ColumnstoreRowgroups, full_text_populations::FullTextPopulations,
        table_memory::TableMemory,
    },
    dataset::MssqlDataset,
    focused_recipe::MssqlFocusedRecipeKind as Focused,
    plan_cache::{memory::CacheEntryMemoryFocus, runtime::CachedStatementLocator},
    request_work::{original::MssqlCurrentRequestPlan, participant::MssqlRequestFocus},
    source_read::{
        MssqlQuestion,
        current_work::CurrentWorkSelection,
        named_statement::{
            NamedStatement,
            fixture::{asked_after_answer, held_by},
        },
    },
    test_support::recorded::PolledIn,
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, NativeRecordIdentity, QueryIdGeneration, SourcePartition, TelemetryStream,
    activity::{AskedChain, RequestWork},
    batch_id,
    collector_fleet::DiagnosticAnalysisIssue,
    recipes::RecipeSubject,
    secondary_recovery::SecondaryReader,
};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) fn missing(what: &str) -> Error {
    Error::invalid(what)
}

/// A server that can't tell what the next question needs is no fault of that question. Any other reason why there's none is.
fn ready(plan: DiagnosticFocusPlan, what: &str) -> Result<DiagnosticFocus> {
    match plan {
        DiagnosticFocusPlan::Ready(focus) => Ok(*focus),
        DiagnosticFocusPlan::Unavailable(DiagnosticAnalysisIssue::Unsupported) => {
            Err(Error::new(ErrorCode::Unsupported, what))
        }
        _ => Err(missing(what)),
    }
}

pub(crate) type Question = (CollectionSubject, CollectionSelection);

/// A busy server can miss an activity capture that a question starts from.
pub(crate) const TRIES: usize = 10;

/// The server and its own partition. That of a database is another one. Both stay the same while the server runs.
pub(crate) struct ThisServer {
    resource: SharedResourceIdentity,
    partition: SourcePartition,
}

pub(crate) async fn this_server(provider: impl Fn() -> MssqlProvider) -> Result<ThisServer> {
    let cancellation = CancellationToken::new();
    let activity = CollectionSelection::plain_activity;
    let mut last = missing("never tried");
    for _ in 0..TRIES {
        let mut captures = OwnedCaptures::new(provider())?;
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

/// The other reads ask about the database or the server, whatever runs there now. The answers to some questions about one
/// request are datasets too.
fn is_about_a_request(recipe: &RecipeDescriptor) -> bool {
    let asks = |question: SourceReadQuestion| recipe.selector == question.selector();
    match &recipe.selector {
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)) => true,
        RecipeSelector::Collection(_) => {
            asks(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile))
                || asks(SourceReadQuestion::ReadableSecondaryRecovery)
        }
        _ => true,
    }
}

/// Whether an incident can ask this after the poll of a whole server.
pub(crate) fn follows_a_server(recipe: &RecipeDescriptor) -> bool {
    let of_a_server = |subject: &RecipeSubject| *subject == RecipeSubject::Shared(SharedResourceKind::Instance);
    is_about_a_request(recipe) && recipe.subjects.iter().any(of_a_server)
}

/// The incident that a read looks into, taken from an activity capture as the collector does. `named` has what no capture
/// shows: the hours of Query Store, the objects and the statements to ask about.
pub(crate) async fn question(
    captures: &mut OwnedCaptures,
    recipe: &RecipeDescriptor,
    server: Option<&ThisServer>,
    polled: PolledIn,
    named: &Value,
) -> Result<Question> {
    let server = || server.ok_or_else(|| missing("not a server of its own"));
    let cancellation = CancellationToken::new();
    // A server of its own answers about its jobs as a whole. Only a cloud database is asked by itself.
    let shared = recipe.id == "mssql.agent-jobs"
        || !recipe.subjects.iter().any(|subject| subject.accepts(&CollectionSubject::Database));
    let subject = match shared || polled == PolledIn::Server {
        true => CollectionSubject::Shared { resource: server()?.resource.clone() },
        false => CollectionSubject::Database,
    };
    let asks = |question: SourceReadQuestion| recipe.selector == question.selector();
    if let RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) = &recipe.selector
        && !is_about_a_request(recipe)
    {
        return Ok((subject, CollectionSelection::plain_snapshot(*dataset)));
    }
    let window = |edge: usize| match named["window"][edge].as_str() {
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
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(Focused::CacheEntryMemory)) => {
            return Ok((subject, Box::pin(cache_entry(captures)).await?));
        }
        _ => {}
    }
    let polled_subject = match polled {
        PolledIn::Database => CollectionSubject::Database,
        PolledIn::Server => subject.clone(),
    };
    let poll = CollectionSelection::plain_activity();
    let activity = Box::pin(captures.capture_on_subject(poll, polled_subject, &cancellation)).await?;
    let context = activity.activity_context()?;
    // A poll of one database can ask the server about its request. That question says in which run it saw the server.
    let partition = match shared && polled == PolledIn::Database {
        true => Some(server()?.partition.clone()),
        false => None,
    };
    let target = |name: &str| {
        let target = &named["targets"][name];
        if target.is_null() { Err(missing("this server has no such object")) } else { Ok(target.clone()) }
    };
    let dataset = |dataset| SnapshotDataset::Native(NativeDataset::Mssql(dataset));
    let selection = match &recipe.selector {
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory) => {
            return Err(missing("only a managed instance has this history"));
        }
        _ if asks(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)) => {
            Box::pin(worker_question(captures, &activity, &context)).await?
        }
        _ if asks(SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile)) => {
            Box::pin(followup(captures, &activity, MssqlQuestion::CurrentExecutionProfile)).await?
        }
        _ if asks(SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions)) => {
            statement_question(&activity, named)?
        }
        _ if asks(SourceReadQuestion::ReadableSecondaryRecovery) => {
            Box::pin(readable_secondary(captures, &activity, &context, subject.clone())).await?
        }
        // The collector asks this about the plan of one request.
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::RetainedPlans)) => {
            Box::pin(followup(captures, &activity, MssqlQuestion::RelationalInputContext)).await?
        }
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            let focus = request(&activity, |focus| focus.original.waiting_on_lock == Some(true))?;
            let chain = rest_of_the_chain(&activity, &focus)?;
            CollectionSelection::blocking_chain(focus, chain)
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
                match partition {
                    Some(run) => CollectionSelection::shared_request_snapshot(dataset, focus, run),
                    None => CollectionSelection::focused_request_snapshot(dataset, focus),
                }
            }
            Focused::PageWait => {
                let focus = page_wait(&activity, partition.is_some())?;
                let dataset = dataset(MssqlDataset::PageWaitTargets);
                match partition {
                    Some(run) => CollectionSelection::shared_wait_snapshot(dataset, focus, run),
                    None => CollectionSelection::focused_wait_snapshot(dataset, focus),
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
                ready(plan, "no writer of this page")?
                    .activity_selection()
                    .ok_or_else(|| missing("no question about writers"))?
            }
            Focused::PageTaskHolders => {
                let tasks = page_tasks(&activity, &context)?;
                let pages = Box::pin(captures.capture_on_subject(tasks, subject.clone(), &cancellation)).await?;
                let mut selected = Err(missing("no waiting task names the holder of its page"));
                for (ordinal, record) in pages.records.iter().enumerate() {
                    let reference = pages.reference(ordinal)?;
                    let plan = activity.with_activity_frame(|frame| {
                        plan_from_later_row(pages.source()?, &record.record, &reference, frame)
                    })?;
                    match ready(plan, "no waiting task names the holder of its page") {
                        Ok(focus) => {
                            selected = focus.activity_selection().ok_or_else(|| missing("no question about holders"));
                            break;
                        }
                        Err(error) if error.code == ErrorCode::Unsupported => selected = Err(error),
                        Err(_) => {}
                    }
                }
                selected?
            }
            Focused::TableMemory => binding::about::<TableMemory>(serde_json::from_value(target("table")?).unwrap()),
            Focused::ColumnstoreRowgroups => {
                binding::about::<ColumnstoreRowgroups>(serde_json::from_value(target("rowgroups")?).unwrap())
            }
            Focused::FullTextPopulations => {
                binding::about::<FullTextPopulations>(serde_json::from_value(target("full_text")?).unwrap())
            }
            Focused::CacheEntryMemory => unreachable!("it starts from a capture of the grants"),
        },
        _ => return Err(missing("no incident of this server asks this")),
    };
    Ok((subject, selection))
}

/// Everybody else that the poll saw in the chain. The collector always asks about them too.
fn rest_of_the_chain(activity: &Captured, focus: &ActivityRequestFocus) -> Result<AskedChain> {
    activity.with_activity_frame(|frame| {
        Ok(culprit_checks::blocking::rest_of_the_chain(&frame.into(), &focus.original.key, None))
    })
}

fn blocking_statements(activity: &Captured) -> Result<CollectionSelection> {
    let focus = request(activity, ActivityRequestFocus::is_blocking_focus)?;
    let chain = rest_of_the_chain(activity, &focus)?;
    DiagnosticFocus::own(MssqlDiagnosticFocus::BlockingStatements { focus: Box::new(focus), chain })
        .activity_selection()
        .ok_or_else(|| missing("no request for the statements of this chain"))
}

/// The first request that a question fits, from the end: the incident's own come last. It works in the database of the
/// poll, or anywhere on the server that was polled. Such a question is about one run of the server.
fn request(activity: &Captured, fits: impl Fn(&ActivityRequestFocus) -> bool) -> Result<ActivityRequestFocus> {
    request_on_any_run(activity, |focus| focus.epoch.is_some() && fits(focus))
}

/// The same for a question that is also asked where the server hides when it started.
fn request_on_any_run(
    activity: &Captured,
    fits: impl Fn(&ActivityRequestFocus) -> bool,
) -> Result<ActivityRequestFocus> {
    let source = activity.source()?;
    let native = source.observation.activity().ok_or_else(|| missing("no activity"))?;
    let context = activity.activity_context()?;
    for (ordinal, record) in activity.records.iter().enumerate().rev() {
        let TelemetryRecord::Activity(row) = &record.record else { continue };
        if !matches!(row.scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::InstanceMember) {
            continue;
        }
        let focus = ActivityRequestFocus {
            partition: context.partition.clone(),
            target: context.target.clone(),
            source: source.source.clone(),
            database_writable: context.database_writable,
            parent: activity.reference(ordinal)?,
            epoch: native.epoch.clone(),
            original_observed_at: native.at.clone(),
            statement_identity: row.statement_identity.clone(),
            original: row.as_ref().clone(),
        };
        if focus.is_valid() && fits(&focus) {
            return Ok(focus);
        }
    }
    let mut seen = BTreeMap::<_, usize>::new();
    for record in &activity.records {
        let TelemetryRecord::Activity(row) = &record.record else { continue };
        let waits_for = row.wait.as_ref().and_then(|wait| wait.native_type.as_deref()).unwrap_or("nothing");
        let has_a_name = row.work() != RequestWork::Unnamed;
        *seen.entry((waits_for, has_a_name, format!("{:?}", row.scope))).or_default() += 1;
    }
    Err(missing(&format!(
        "no request is in this state now. What each one waits for, whether its work has a name, its place, and how many: {seen:?}"
    )))
}

/// The request with the most work behind it: the parallel one, if there is one.
fn running(activity: &Captured) -> Result<ActivityRequestFocus> {
    let of = |application| request_of(activity, Some(application));
    of("measured parallel").or_else(|_| of("measured work")).or_else(|_| request_of(activity, None))
}

fn request_of(activity: &Captured, application: Option<&str>) -> Result<ActivityRequestFocus> {
    request_on_any_run(activity, |focus| {
        let client = focus.original.client.as_ref().and_then(|client| client.application.as_deref());
        focus.is_current_request_work_focus() && (application.is_none() || client == application)
    })
}

fn page_wait(activity: &Captured, tempdb: bool) -> Result<ActivityWaitFocus> {
    let page = |focus: &ActivityRequestFocus, tempdb: bool| {
        focus.original.wait.as_ref().and_then(|wait| {
            let is_page = |kind| matches!(kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo);
            wait.identified_resources
                .iter()
                .find(|resource| is_page(resource.kind) && (resource.native.id.starts_with("2:") == tempdb))
                .cloned()
        })
    };
    let waits = |tempdb| {
        let participant = request(activity, |focus| page(focus, tempdb).is_some())?;
        let resource = page(&participant, tempdb).ok_or_else(|| missing("no page"))?;
        Ok(ActivityWaitFocus { participant, resource })
    };
    // Everybody shares tempdb, so the requests of one database wait for its pages too.
    if tempdb { waits(true) } else { waits(false).or_else(|_| waits(true)) }
}

fn page_tasks(activity: &Captured, context: &NativeReadContext) -> Result<CollectionSelection> {
    if !context.has_qualified_local_owner() {
        return Err(missing("this poll can't say which run of the server the tasks belong to"));
    }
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

/// What the collector asks about compiled queries: after a request that waits to compile, or else about the query of a run
/// that failed. No recording has the history of the queries, so a row of the poll stands in for the one about that run.
pub(crate) async fn compiled_queries(
    captures: &mut OwnedCaptures,
    query: NativeQueryIdentity,
    query_ids: QueryIdGeneration,
) -> Result<CollectionSelection> {
    let cancellation = CancellationToken::new();
    let activity = Box::pin(captures.capture(CollectionSelection::plain_activity(), &cancellation)).await?;
    let waits = request(&activity, |focus| focus.is_compilation_admission_focus()).ok();
    let admission = match &waits {
        Some(waits) => {
            let dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission));
            let gateways = CollectionSelection::focused_request_snapshot(dataset, waits.clone());
            match Box::pin(captures.capture(gateways, &cancellation)).await {
                Ok(gateways) => Some((waits.parent.clone(), Box::new(gateways.reference(0)?))),
                // An old version doesn't show its gateways, so nobody asks after a wait there.
                Err(error) if error.code == ErrorCode::Unsupported => None,
                Err(error) => return Err(error),
            }
        }
        None => None,
    };
    let (basis, prerequisite) = match admission {
        Some((request, observation)) => (request, MssqlPrerequisite::CompilationAdmission { observation }),
        None => {
            let mut run = activity.reference(0)?;
            run.stream = TelemetryStream::QueryRuntime;
            run.native_key = NativeRecordIdentity::Runtime(NativeIdentity::new(&query.query_id));
            run.batch_id = batch_id(&run.capture.observation_id, run.stream)?;
            (run, MssqlPrerequisite::ObservedQueryHistoryFailure { query, query_ids })
        }
    };
    let (question, context) =
        (SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory), activity.activity_context()?);
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::Mssql(prerequisite),
    };
    let execution = SourceReadExecutionScope::from_context(question, &context)?;
    Ok(CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) })
}

/// Whoever reads on a secondary can be in the way of its redo. The poll of a whole server names the role of no database, so
/// the answer about the work of the request says it there.
async fn readable_secondary(
    captures: &mut OwnedCaptures,
    activity: &Captured,
    context: &NativeReadContext,
    subject: CollectionSubject,
) -> Result<CollectionSelection> {
    let question = SourceReadQuestion::ReadableSecondaryRecovery;
    let no_secondary = |_| missing("this server has no readable secondary");
    let (reader, seen) = if context.target.database().is_some() {
        (request(activity, |focus| focus.is_readable_secondary_recovery_focus()).map_err(no_secondary)?, None)
    } else {
        let reader = running(activity)?;
        let asked = CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, reader.clone());
        let work = Box::pin(captures.capture_on_subject(asked, subject, &CancellationToken::new())).await?;
        let is_secondary = work.records.first().is_some_and(|record| {
            let TelemetryRecord::Operational(row) = &record.record else { return false };
            let Some(EngineFact::Mssql(fact)) = row.body.engine_fact() else { return false };
            fact.current_request_work().is_some_and(|point| point.work.database_writable == Some(false))
        });
        if !is_secondary {
            return Err(missing("no request reads from a readable secondary"));
        }
        (reader, Some(Box::new(work.reference(0)?)))
    };
    let focus = SourceReadFocus {
        basis: Box::new(reader.parent.clone()),
        target: reader.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader(SecondaryReader {
            request: Box::new(reader),
            seen,
        }),
    };
    let execution = SourceReadExecutionScope::from_context(question, context)?;
    Ok(CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) })
}

/// The entry of a statement whose grants an earlier capture has. Only Azure SQL Database answers both.
async fn cache_entry(captures: &mut OwnedCaptures) -> Result<CollectionSelection> {
    let grants = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants));
    let grants =
        Box::pin(captures.capture(CollectionSelection::plain_snapshot(grants), &CancellationToken::new())).await?;
    let context = grants.source()?.snapshot_read_context()?;
    let statement = grants.records.iter().find_map(|record| match &record.record {
        TelemetryRecord::Operational(row) => match row.body.engine_fact()? {
            EngineFact::Mssql(MssqlFact::MssqlStatementGrants(grant)) => Some(grant.context.clone()),
            _ => None,
        },
        _ => None,
    });
    let statements = vec![statement.ok_or_else(|| missing("no statement with a grant"))?];
    Ok(binding::cache_entry_memory_selection(CacheEntryMemoryFocus { context, statements }))
}

/// As many statements as one question names. The script chose those with the largest plans, and whose they are changes
/// nothing for the server. Without a choice it's about the statement at which the poll saw a request.
fn statement_question(activity: &Captured, named: &Value) -> Result<CollectionSelection> {
    let (basis, prerequisite) = match &named["statements"] {
        Value::Null => {
            let request = running(activity)?;
            let statement = NamedStatement::of_request(&request).ok_or_else(|| missing("the poll names no plan"))?;
            let basis = request.parent.clone();
            let (request, statement) = (Box::new(request), Box::new(statement));
            (basis, MssqlPrerequisite::ObservedEndedRequest { request, statement })
        }
        chosen => {
            let chosen: Vec<CachedStatementLocator> =
                serde_json::from_value(chosen.clone()).map_err(|_| missing("no statement"))?;
            let statements = chosen.into_iter().map(|locator| held_by("1", locator)).collect();
            (activity.reference(0)?, asked_after_answer(statements))
        }
    };
    // A capture of the plan cache doesn't say whether the database is writable, and a question has to know that. The poll does.
    let (question, context) =
        (SourceReadQuestion::Mssql(MssqlQuestion::StatementDefinitions), activity.activity_context()?);
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: context.target.clone(),
        question,
        prerequisite: SourceReadPrerequisite::Mssql(prerequisite),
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
    // The reason of each says what the server lacks. The last one alone would only be about somebody else.
    let mut reasons = Vec::new();
    // A release that lacks the read before this one refuses it for everybody.
    let mut code = ErrorCode::InvalidInput;
    for application in [Some("measured parallel"), Some("measured work"), Some("measured pages"), None] {
        let selected = match request_of(activity, application) {
            Ok(asked) => Box::pin(followup_about(captures, activity, question, asked)).await,
            Err(error) => Err(error),
        };
        match selected {
            Ok(selection) => return Ok(selection),
            Err(error) => {
                code = error.code;
                reasons.push(format!("{}: {}", application.unwrap_or("anybody"), error.message));
            }
        }
    }
    let mut error = missing(&reasons.join("; "));
    error.code = code;
    Err(error)
}

async fn followup_about(
    captures: &mut OwnedCaptures,
    activity: &Captured,
    question: MssqlQuestion,
    asked: ActivityRequestFocus,
) -> Result<CollectionSelection> {
    let selection = CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, asked.clone());
    let subject = match &asked.target {
        CollectionTarget::Shared(server) => CollectionSubject::Shared { resource: server.clone() },
        CollectionTarget::Database(_) | CollectionTarget::ConfiguredConnection(_) => CollectionSubject::Database,
    };
    let work = Box::pin(captures.capture_on_subject(selection, subject, &CancellationToken::new())).await?;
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
