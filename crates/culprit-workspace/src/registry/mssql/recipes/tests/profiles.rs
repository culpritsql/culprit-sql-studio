use super::*;
use crate::SourceProfileAdmission;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_portable_roster::engine_ids;
use culprit_protocol::RecipePurpose;
use culprit_protocol::{ActivityPopulation, CollectionSubject, NativeReadContext, SourceShutdown};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn investigation_context(request: &CollectionRequest) -> NativeReadContext {
    if let Some(focus) = request.focus() {
        return NativeReadContext {
            target: focus.target.clone(),
            partition: focus.partition.clone(),
            database_writable: focus.database_writable,
            observed_from: focus.original_observed_at.clone(),
            observed_until: focus.original_observed_at.clone(),
        };
    }
    culprit_core::facts::mssql::cache_entry_focus(request).unwrap().context.clone()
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
        let context = investigation_context(request);
        let scope = DiagnosticScope {
            native_epoch: context.partition.native_epoch().map(str::to_owned),
            target: context.target,
            partition: context.partition,
            source: culprit_core::source_id::SESSIONS.into(),
            population: DiagnosticPopulation::Activity {
                population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
            },
            measurement_scope: culprit_model::MeasurementScope::Database,
        };
        RecipeExecutionAdmission::for_scope(
            recipe,
            RecipeCostScope::from_diagnostic(&scope, &recipe.selector),
            &request.budget,
        )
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

#[tokio::test]
async fn scripted_readers_require_their_registered_policy_and_original_approval() {
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let binding = unused_provider("no-native-dispatch.invalid");
    for id in [
        "mssql.missing-indexes",
        "mssql.plan-cache-summary",
        "mssql.replication",
        "mssql.query-history",
        "mssql.resource-history",
        "mssql.statistics",
        "mssql.index-operations",
        "mssql.deadlock-history",
        "mssql.blocking",
        "mssql.cleanup",
        "mssql.cache-entry-memory",
        "mssql.settings",
        "mssql.wait-counters",
    ] {
        let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.id == id).unwrap();
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: selection(recipe.selector.clone()),
            budget: recipe.budget.clone(),
        };
        let active = Arc::new(AtomicBool::new(true));
        let profile = safety_admission(&request, recipe, active.clone());
        let mut changed_recipe = recipe.clone();
        let RecipeAdmission::BuiltinSafety(policy) = &mut changed_recipe.admission else { unreachable!() };
        policy.templates_sha256 = digest(b"other SQL templates");
        let changed = safety_admission(&request, &changed_recipe, active.clone());
        assert!(
            binding.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &changed }).is_err(),
            "{id}"
        );

        let mut changed_budget = request.clone();
        changed_budget.budget.max_queries -= 1;
        assert!(
            binding
                .telemetry_source(TelemetryRequest::Profiled { request: &changed_budget, profile: &profile })
                .is_err(),
            "{id}"
        );

        if recipe.purpose == RecipePurpose::Investigation {
            let context = investigation_context(&request);
            let approval = crate::registry::mssql::builtin_guard(&request, Some(&profile)).unwrap().unwrap();
            approval
                .bind_native(&context, Some(1))
                .unwrap_or_else(|error| panic!("{id} could not bind its original context {context:?}: {error}"));
            approval.verify_final(&context, Some(1)).unwrap();
            assert!(approval.verify_final(&context, Some(2)).is_err(), "{id}");
        }
        let mut source =
            binding.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &profile }).unwrap();
        assert_eq!(source.query_count(), 0, "{id}");
        active.store(false, Ordering::Release);
        let error = source.describe().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{id}");
        assert_eq!(source.query_count(), 0, "{id}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent, "{id}");
        assert!(
            binding.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &profile }).is_err(),
            "{id}"
        );
    }
}
