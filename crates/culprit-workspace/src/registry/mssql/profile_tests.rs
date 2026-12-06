use super::*;
use culprit_collector_host::analytical::test_support::{QualificationFixture, QualificationFixtureCase};
use culprit_core::{
    engine_ids,
    evidence::test_support::baseline_profile_expectation,
    telemetry::{CollectionBudget, CollectionSelection, CollectionStop, CollectionSubject, NativeReadContext},
};
use std::sync::atomic::{AtomicBool, Ordering};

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
    let provider = MssqlBinding(
        MssqlProvider::new(&culprit_core::ConnectionSpec {
            engine: Some(engine_ids::MSSQL),
            host: "no-native-dispatch.invalid".into(),
            database: Some("shop".into()),
            user: Some("monitor".into()),
            ..Default::default()
        })
        .unwrap(),
    );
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
    let provider = MssqlBinding(
        MssqlProvider::new(&culprit_core::ConnectionSpec {
            engine: Some(engine_ids::MSSQL),
            host: "no-native-dispatch.invalid".into(),
            database: Some("shop".into()),
            user: Some("monitor".into()),
            transport: Some(Arc::new(RetiringRoute { active, calls: calls.clone() })),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut source = provider.telemetry_source_for_profile(&request, &admission).unwrap();
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(source.read_metrics().is_none_or(|metrics| metrics.templates.is_empty()));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
