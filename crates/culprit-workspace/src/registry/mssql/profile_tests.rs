use super::*;
use crate::capture_fixtures::{
    baseline_profile::baseline_profile_expectation, source_partitions::replica_activity_evidence_cases,
};
use culprit_core::telemetry::{CollectionSelection, RecipeCostScope};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, NativeReadContext};
use culprit_protocol::{SourceShutdown, connection::ConnectionSpec};
use std::sync::atomic::{AtomicBool, Ordering};

fn profile_binding(transport: Option<Arc<dyn culprit_protocol::connection::ConnectionTransport>>) -> MssqlBinding {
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
    let (source, _) = replica_activity_evidence_cases().remove(0);
    source.activity_read_context().unwrap()
}

#[tokio::test]
async fn profiled_census_preserves_a_refused_database_read_and_stops_before_requesting_sessions() {
    use culprit_model::{Error, ErrorCode};
    use culprit_mssql::row::Val;
    use culprit_mssql_provider::native_test_support::scripted::{self, ScriptError, database_context, replace};

    let request = census_request();
    let admission = baseline_profile_expectation(&request, &census_context(), || true);
    let refused = [ErrorCode::PermissionDenied, ErrorCode::NotFound, ErrorCode::AuthFailed]
        .map(|code| (code, vec![Err(ScriptError::Source(Error::new(code, "database unavailable")))]));
    let azure = || Ok(vec![scripted::azure_metadata()]);
    let restricted = vec![azure(), Ok(vec![replace(&database_context(5), &[("database_wide", Val::Int(0))])])];
    let invisible = vec![azure(), Ok(vec![])];
    for (code, replies) in
        refused.into_iter().chain([(ErrorCode::PermissionDenied, restricted), (ErrorCode::NotFound, invisible)])
    {
        let expected_reads = replies.len() as u32;
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
        let provider = MssqlBinding(driver);
        let mut source =
            provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
        let refusal = source.describe().await.unwrap_err();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
        assert_eq!(source.query_count(), expected_reads);
        assert_eq!(refusal.code, code);
        assert_eq!(CollectionStop::from_error(&refusal), CollectionStop::SourceUnavailable);
    }
}

#[tokio::test]
async fn an_activity_poll_of_an_unapproved_release_names_it_and_does_not_look_like_another_server() {
    use culprit_model::error::SourceRefusal;
    use culprit_mssql::row::Val;
    use culprit_mssql_provider::native_test_support::scripted::{
        self, database_context, instance_epoch, metadata_of, replace,
    };

    let request = census_request();
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(&request)).unwrap();
    let culprit_core::telemetry::RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else {
        panic!("the collector polls with the built-in approval")
    };
    let admission = SourceProfileAdmission::for_builtin(
        culprit_model::plan::digest(b"installed-activity-route"),
        *policy.clone(),
        None,
        request.budget.clone(),
        || true,
    )
    .unwrap();
    let replies = vec![
        Ok(vec![replace(&metadata_of(3), &[("major", Val::Text("15".into()))])]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![replace(&database_context(3), &[("major", Val::Int(15))])]),
    ];
    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), replies).unwrap();
    let provider = MssqlBinding(driver);
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
    let refused = source.describe().await.unwrap_err();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceUnavailable);
    let Some(SourceRefusal::UnapprovedRelease { found, .. }) = &refused.diagnostic().unwrap().refusal else {
        panic!("{refused:?}")
    };
    assert_eq!(found, "SQL Server 2019");
}

#[tokio::test]
async fn retired_builtin_profile_starts_no_authentication_setup_or_native_source_work() {
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let request = census_request();
    let admission = baseline_profile_expectation(&request, &census_context(), move || flag.load(Ordering::Acquire));
    let provider = profile_binding(None);
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn retirement_while_resolving_the_route_stops_before_tcp_login_or_set_without_losing_close_ownership() {
    use culprit_protocol::connection::{ConnectionEndpoint, ConnectionTransport};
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
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &admission }).unwrap();
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(source.read_metrics().is_none_or(|metrics| metrics.templates.is_empty()));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn safety_profile_guard_enforces_exact_budget_and_refuses_revoked_execution_profile_admission() {
    use crate::capture_fixtures::current_execution_profile::{ExecutionProfileCase, current_execution_profile_fixture};
    use culprit_core::telemetry::{RecipeAdmission, RecipeExecutionAdmission, SourceReadExecutionScope};
    use culprit_model::plan::digest;
    let fixture = current_execution_profile_fixture(ExecutionProfileCase::Observed);
    let focus = fixture.focus;
    let context = focus.original_context(&fixture.basis_source).unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
    let recipe =
        registration.telemetry_recipes().iter().find(|recipe| recipe.id == "mssql.current-execution-profile").unwrap();
    let admission =
        RecipeExecutionAdmission::for_scope(recipe, RecipeCostScope::NativeRead(execution.clone()), &recipe.budget)
            .unwrap();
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
    assert!(
        provider
            .telemetry_source(TelemetryRequest::Profiled { request: &different_budget, profile: &profile })
            .is_err()
    );
    let mut source =
        provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &profile }).unwrap();
    assert_eq!(source.query_count(), 0);
    active.store(false, Ordering::Release);
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(provider.telemetry_source(TelemetryRequest::Profiled { request: &request, profile: &profile }).is_err());
}
