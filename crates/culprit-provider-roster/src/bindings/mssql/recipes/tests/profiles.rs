use super::*;
use crate::SourceProfileAdmission;
use crate::mssql::activity_routes::page_targets::{holder_focus, writer_focus};
use crate::mssql::telemetry_routes::recorded::asked_after_a_server;
use crate::mssql::{
    EngineFact, MssqlFact,
    selections::{page_task_holders_selection, page_wait_writers_selection},
};
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_mssql::focused_recipe::MssqlFocusedRecipeKind as Focused;
use culprit_mssql_provider::native_test_support::scripted::{self, ScriptError};
use culprit_protocol::RecipePurpose;
use culprit_protocol::{ActivityPopulation, CollectionSubject, CollectionTarget, NativeReadContext, SourceShutdown};
use futures_util::FutureExt;
use std::{
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// The request a collector sends for a recipe. An investigation carries the question that selects the recipe.
async fn collected(recipe: &RecipeDescriptor, kind: RecipeSubject) -> CollectionRequest {
    if let Some(request) = asked_after_a_server(recipe, kind).await {
        return request;
    }
    let question = SourceReadQuestion::all()
        .find(|question| recipe.purpose == RecipePurpose::Investigation && question.selector() == recipe.selector);
    let (subject, selection) = match question {
        Some(question) => {
            let subject = subject(kind);
            let selection = source_read(question, &subject);
            (subject, selection)
        }
        None => {
            let mut selection = match &recipe.selector {
                // These readers look for the statement, the starts and the task that a server named.
                RecipeSelector::Focused(FocusedRecipeKind::Mssql(Focused::PageTaskHolders)) => {
                    page_task_holders_selection(holder_focus().await)
                }
                RecipeSelector::Focused(FocusedRecipeKind::Mssql(Focused::PageWaitWriters)) => {
                    page_wait_writers_selection(writer_focus().await)
                }
                selector => selection(selector.clone()),
            };
            (selected_subject(&recipe.id, kind, &mut selection), selection)
        }
    };
    CollectionRequest { subject, selection, budget: recipe.budget.clone() }
}

pub(super) fn request_context(focus: &ActivityRequestFocus) -> NativeReadContext {
    NativeReadContext {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        database_writable: focus.database_writable,
        observed_from: focus.original_observed_at.clone(),
        observed_until: focus.original_observed_at.clone(),
    }
}

fn investigation_context(request: &CollectionRequest) -> NativeReadContext {
    let context = match &request.selection {
        CollectionSelection::SourceRead { execution, .. } => NativeReadContext {
            target: execution.target(),
            partition: execution.partition().clone(),
            database_writable: execution.database_writable(),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
        },
        CollectionSelection::Snapshot { input: Some(SnapshotInput::Target(target)), .. } => match target.as_ref() {
            EngineFact::Mssql(MssqlFact::PageWaitTasksSelection { original_context, .. }) => {
                original_context.as_ref().clone()
            }
            EngineFact::Mssql(MssqlFact::CacheEntryMemorySelection(focus)) => focus.context.clone(),
            EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(focus)) => request_context(&focus.participant),
            EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(focus)) => request_context(&focus.waiter.participant),
            other => panic!("{other:?} selects no investigation with a built-in policy"),
        },
        _ => match (request.focus(), &request.subject) {
            (Some(focus), _) => request_context(focus),
            // It asks about everybody on the server, in the run that the poll saw.
            (None, CollectionSubject::Shared { resource }) => NativeReadContext {
                target: CollectionTarget::Shared(resource.clone()),
                partition: SourcePartition::InstanceLocal {
                    member: Some(resource.clone()),
                    epoch: Some("native-epoch".into()),
                },
                database_writable: None,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:00Z".into(),
            },
            (None, _) => panic!("the original request of an investigation"),
        },
    };
    match &request.subject {
        CollectionSubject::Shared { resource } => {
            NativeReadContext { target: CollectionTarget::Shared(resource.clone()), database_writable: None, ..context }
        }
        _ => context,
    }
}

fn execution_scope(request: &CollectionRequest, recipe: &RecipeDescriptor) -> RecipeCostScope {
    if let CollectionSelection::SourceRead { execution, .. } = &request.selection {
        return RecipeCostScope::NativeRead(execution.as_ref().clone());
    }
    let context = investigation_context(request);
    let source = culprit_core::source_id::SESSIONS.to_owned();
    // A question with a partition of its own is about the server alone. After a poll it keeps the scope of that poll.
    let is_about_the_server_alone = matches!(
        &request.selection,
        CollectionSelection::Snapshot { input: Some(SnapshotInput::Focused { partition: Some(_), .. }), .. }
    );
    let measurement_scope = match &context.target {
        CollectionTarget::Shared(target) if is_about_the_server_alone => {
            return RecipeCostScope::SharedResource { target: target.clone(), partition: context.partition, source };
        }
        CollectionTarget::Shared(_) => culprit_model::MeasurementScope::Server,
        _ => culprit_model::MeasurementScope::Database,
    };
    let scope = DiagnosticScope {
        native_epoch: context.partition.native_epoch().map(str::to_owned),
        target: context.target,
        partition: context.partition,
        source,
        population: DiagnosticPopulation::Activity {
            population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
        },
        measurement_scope,
        only_writer: false,
        hidden_start: None,
    };
    RecipeCostScope::from_diagnostic(&scope, &recipe.selector)
}

fn safety_admission(
    request: &CollectionRequest,
    recipe: &RecipeDescriptor,
    active: Arc<AtomicBool>,
) -> SourceProfileAdmission {
    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("installed SQL Server safety policy")
    };
    let scope = (recipe.purpose == RecipePurpose::Investigation).then(|| {
        RecipeExecutionAdmission::for_scope(recipe, execution_scope(request, recipe), &request.budget)
            .unwrap()
            .scope()
            .clone()
    });
    SourceProfileAdmission::for_builtin(
        digest(b"installed-scripted-sql-read"),
        *policy.clone(),
        scope,
        request.budget.clone(),
        move || active.load(Ordering::Acquire),
    )
    .unwrap()
}

/// The statements one reader sends over `connection`, whose first answer is an error.
async fn statements_sent(connection: u64, request: TelemetryRequest<'_>) -> (usize, CollectionStop) {
    let answer = Err(ScriptError::Stopped(CollectionStop::TimedOut));
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(connection), vec![answer]).unwrap();
    let mut source = MssqlBinding::bind(driver).telemetry_source(request).unwrap();
    let error = source.describe().await.unwrap_err();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    (trace.calls().len(), CollectionStop::from_error(&error))
}

/// Open one recipe with its own policy and with others, and see who sends a statement.
async fn requires_its_policy(binding: &MssqlBinding, recipe: &RecipeDescriptor, kind: RecipeSubject) {
    let request = collected(recipe, kind).await;
    let active = Arc::new(AtomicBool::new(true));
    let profile = safety_admission(&request, recipe, active.clone());
    let approved = TelemetryRequest::Profiled { request: &request, profile: &profile };
    let mut changed_recipe = recipe.clone();
    let RecipeAdmission::BuiltinSafety(policy) = &mut changed_recipe.admission else { unreachable!() };
    policy.templates_sha256 = digest(b"other SQL templates");
    let changed = safety_admission(&request, &changed_recipe, active.clone());
    assert!(binding.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &changed }).is_err());

    let mut changed_budget = request.clone();
    changed_budget.budget.max_queries -= 1;
    let changed = TelemetryRequest::Profiled { request: &changed_budget, profile: &profile };
    assert!(binding.telemetry_source(changed).is_err());

    if recipe.purpose == RecipePurpose::Investigation {
        let context = investigation_context(&request);
        let approval = crate::mssql::activity_approval(&request, Some(&profile)).unwrap().unwrap();
        let approval = approval.guard();
        approval
            .bind_native(&context, Some(1))
            .unwrap_or_else(|error| panic!("could not bind its original context {context:?}: {error}"));
        approval.verify_final(&context, Some(1)).unwrap();
        assert!(approval.verify_final(&context, Some(2)).is_err());
    }

    // Nobody opened connection 0. Only a reader that holds its approval refuses it before the first statement.
    let ordinary = statements_sent(0, TelemetryRequest::Ordinary(&request)).await;
    assert_eq!(ordinary, (1, CollectionStop::TimedOut));
    assert_eq!(statements_sent(0, approved).await, (0, CollectionStop::SourceChanged), "its reader holds no approval");

    let mut source = binding.telemetry_source(approved).unwrap();
    assert_eq!(source.query_count(), 0);
    active.store(false, Ordering::Release);
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(binding.telemetry_source(approved).is_err());
}

#[tokio::test]
async fn every_builtin_recipe_requires_its_registered_policy_and_its_reader_holds_the_approval() {
    let declared = crate::mssql::declaration();
    let binding = unused_provider("no-native-dispatch.invalid");
    let (mut covered, mut wrong) = (BTreeSet::new(), Vec::new());
    for recipe in &declared.recipes {
        if !matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)) {
            continue;
        }
        covered.insert(recipe.id.as_str());
        for &kind in &recipe.subjects {
            // The panic's own message says what the recipe did.
            if AssertUnwindSafe(requires_its_policy(&binding, recipe, kind)).catch_unwind().await.is_err() {
                wrong.push(format!("{} / {kind:?}", recipe.id));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(covered, builtin_safety::builtin_safety_ids());
}
