use super::*;
use culprit_collector_host::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_core::{
    engine_ids,
    evidence::test_support::baseline_profile_expectation,
    telemetry::{CollectionBudget, CollectionSelection, CollectionStop, CollectionSubject, NativeReadContext},
};
use std::sync::atomic::{AtomicBool, Ordering};

fn profile_binding(transport: Option<Arc<dyn culprit_core::ConnectionTransport>>) -> MssqlBinding {
    MssqlBinding(
        MssqlProvider::new(&ConnectionSpec {
            engine: Some(engine_ids::MSSQL),
            host: "no-native-dispatch.invalid".into(),
            database: Some("shop".into()),
            user: Some("monitor".into()),
            transport,
            ..Default::default()
        })
        .unwrap(),
    )
}

fn census_request() -> CollectionRequest {
    let mut request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    };
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(&request)).unwrap();
    request.budget = request.budget.intersection(&recipe.budget);
    request
}

fn census_context() -> NativeReadContext {
    QualificationFixture::baseline_activity(QualificationFixtureCase::Unconfirmed)
        .source
        .activity_read_context()
        .unwrap()
}

#[tokio::test]
async fn retired_builtin_profile_starts_no_authentication_setup_or_native_source_work() {
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let request = census_request();
    let admission = baseline_profile_expectation(&request, &census_context(), move || flag.load(Ordering::Acquire));
    let provider = profile_binding(None);
    let mut source = provider.telemetry_source_for_profile(&request, &admission).unwrap();
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn retirement_while_resolving_the_route_stops_before_tcp_login_or_set_without_losing_close_ownership() {
    use culprit_core::{ConnectionEndpoint, ConnectionTransport};
    use std::sync::atomic::AtomicUsize;
    struct RetiringRoute {
        active: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl ConnectionTransport for RetiringRoute {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.active.store(false, Ordering::Release);
            Ok(ConnectionEndpoint::new("127.0.0.1:9".parse().unwrap()))
        }
    }
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let request = census_request();
    let admission = baseline_profile_expectation(&request, &census_context(), move || flag.load(Ordering::Acquire));
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = profile_binding(Some(Arc::new(RetiringRoute { active, calls: calls.clone() })));
    let mut source = provider.telemetry_source_for_profile(&request, &admission).unwrap();
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(source.read_metrics().is_none_or(|metrics| metrics.templates.is_empty()));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn safety_profile_guard_enforces_exact_budget_and_refuses_revoked_execution_profile_admission() {
    use culprit_core::evidence::test_support::{ExecutionProfileCase, current_execution_profile_fixture};
    use culprit_core::telemetry::{RecipeAdmission, RecipeExecutionAdmission, SourceReadExecutionScope, digest};
    let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
    let focus = fixture.focus;
    let context = focus.original_context(&fixture.basis_source).unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe =
        registration.telemetry_recipes().iter().find(|recipe| recipe.id == "mssql.current-execution-profile").unwrap();
    let admission = RecipeExecutionAdmission::for_source_read(recipe, &execution, &recipe.budget).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("registered execution profile safety")
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { execution: Box::new(execution), focus: Box::new(focus) },
        budget: recipe.budget.clone(),
    };
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let profile = SourceProfileAdmission::for_builtin(
        digest(b"mssql-current-execution-profile-route"),
        *policy.clone(),
        Some(admission.scope().clone()),
        request.budget.clone(),
        move || flag.load(Ordering::Acquire),
    )
    .unwrap();
    let provider = profile_binding(None);
    let mut different_budget = request.clone();
    different_budget.budget.max_queries -= 1;
    assert!(provider.telemetry_source_for_safety(&different_budget, &profile).is_err());
    let mut source = provider.telemetry_source_for_safety(&request, &profile).unwrap();
    assert_eq!(source.query_count(), 0);
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(provider.telemetry_source_for_safety(&request, &profile).is_err());
}
