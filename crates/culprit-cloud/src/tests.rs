use super::*;
use culprit_model::error::Result;
use culprit_portable_roster::engine_ids;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

#[test]
fn native_provider_selection_uses_metadata_without_authentication_or_network_work() {
    let services = CloudServices::default()
        .with_metrics_provider(Arc::new(test_support::azure()))
        .with_metrics_provider(Arc::new(test_support::aws()));
    for (host, expected) in [
        ("fixture.database.windows.net", true),
        ("fixture.abc.us-east-1.rds.amazonaws.com", true),
        ("fixture.invalid", false),
    ] {
        assert_eq!(
            services.recognizes(&test_support::connection("fixture", engine_ids::MSSQL, host, Some("shop"))),
            expected
        );
    }
}
#[test]
fn built_in_recognizers_preserve_the_host_matrix_for_all_engines() {
    let azure = test_support::azure();
    let aws = test_support::aws();
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id()) {
        let cases = [
            (" Shop.database.windows.net. ", Some("orders"), Some(engine_ids::MSSQL), false),
            ("shop.database.windows.net .", Some("orders"), Some(engine_ids::MSSQL), false),
            ("shop.database.usgovcloudapi.net", Some("orders"), Some(engine_ids::MSSQL), false),
            ("shop.database.chinacloudapi.cn", Some("orders"), Some(engine_ids::MSSQL), false),
            ("shop.database.windows.net", Some("o'rders"), None, false),
            ("shop.database.windows.net", None, None, false),
            ("database.windows.net", Some("orders"), None, false),
            ("shop.database.windows.net.invalid", Some("orders"), None, false),
            ("shop.sql.azuresynapse.net", Some("orders"), None, false),
            ("shop.datawarehouse.fabric.microsoft.com", Some("orders"), None, false),
            ("shop.postgres.database.azure.com", None, Some(engine_ids::POSTGRES), false),
            ("shop.postgres.database.usgovcloudapi.net", None, Some(engine_ids::POSTGRES), false),
            ("shop.postgres.database.chinacloudapi.cn", None, Some(engine_ids::POSTGRES), false),
            ("shop.mysql.database.azure.com", None, Some(engine_ids::MYSQL), false),
            ("shop.mysql.database.usgovcloudapi.net", None, Some(engine_ids::MYSQL), false),
            ("shop.mysql.database.chinacloudapi.cn", None, Some(engine_ids::MYSQL), false),
            ("not_valid.postgres.database.azure.com", None, None, false),
            ("shop.notpostgres.database.azure.com", None, None, false),
            ("shop.abc.us-east-1.rds.amazonaws.com", None, None, true),
            ("SHOP.ABC.US-EAST-1.RDS.AMAZONAWS.COM.", None, None, true),
            ("shop.cluster-ro-abc.eu-central-1.rds.amazonaws.com", None, None, true),
            ("shop.abc.cn-north-1.rds.amazonaws.com.cn", None, None, true),
            ("shop.proxy-abc.us-east-1.rds.amazonaws.com", None, None, false),
            ("1shop.abc.us-east-1.rds.amazonaws.com", None, None, false),
            ("shop.invalid", None, None, false),
        ];
        for (host, database, azure_owner, rds) in cases {
            let connection = test_support::connection("fixture", engine.clone(), host, database);
            let azure_expected = azure_owner.as_ref() == Some(&engine);
            assert_eq!(MetricsProvider::recognizes(&azure, &connection), azure_expected, "{engine:?} {host}");
            assert_eq!(PostureProvider::recognizes(&azure, &connection), azure_expected, "{engine:?} {host}");
            assert_eq!(MetricsProvider::recognizes(&aws, &connection), rds, "{engine:?} {host}");
            assert_eq!(PostureProvider::recognizes(&aws, &connection), rds, "{engine:?} {host}");
        }
    }
}

#[test]
fn the_sql_servers_of_azure_are_matched_without_ascii_case_and_unknown_services_are_declined() {
    let azure = test_support::azure();
    let aws = test_support::aws();
    let mut connection =
        test_support::connection("fixture", engine_ids::MSSQL, "shop.database.windows.net", Some("orders"));
    connection.host_policy.azure.as_mut().unwrap().resource_type = "microsoft.sql/SERVERS";
    assert!(MetricsProvider::recognizes(&azure, &connection));
    assert!(PostureProvider::recognizes(&azure, &connection));

    connection.host_policy.azure.as_mut().unwrap().resource_type = "Microsoft.Example/servers";
    assert!(!MetricsProvider::recognizes(&azure, &connection));
    assert!(!PostureProvider::recognizes(&azure, &connection));
    assert!(!MetricsProvider::recognizes(&aws, &connection));
    assert!(!PostureProvider::recognizes(&aws, &connection));
}

struct Discovery(Arc<AtomicUsize>);
#[async_trait]
impl DiscoveryProvider for Discovery {
    fn cloud(&self) -> Cloud {
        Cloud::Azure
    }
    async fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResult> {
        assert_eq!(request.terms, ["fixture"]);
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(DiscoveryResult::default())
    }
}

#[tokio::test]
async fn scoped_cloud_services_filter_extension_rows_before_returning_them() {
    struct Extension;
    #[async_trait]
    impl DiscoveryProvider for Extension {
        fn cloud(&self) -> Cloud {
            Cloud::Azure
        }
        async fn discover(&self, _: &DiscoveryRequest) -> Result<DiscoveryResult> {
            Ok(DiscoveryResult {
                items: [engine_ids::MSSQL, engine_ids::POSTGRES]
                    .into_iter()
                    .map(|engine| DiscoveredDatabase {
                        engine,
                        alias: "shop".into(),
                        cloud: Cloud::Azure,
                        environment: culprit_model::Environment::Development,
                        host: "db.example.test".into(),
                        server: "db".into(),
                        database: "shop".into(),
                        location: String::new(),
                        subscription: String::new(),
                        resource_group: String::new(),
                        port: None,
                        user: None,
                        region: None,
                        auth: culprit_model::AuthKind::PASSWORD,
                        saved_as: None,
                        review: None,
                        candidate_id: None,
                    })
                    .collect(),
                ..Default::default()
            })
        }
    }

    let registry = CloudServices::default().with_discovery_provider(Arc::new(Extension));
    let request = DiscoveryRequest::default();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let scoped = registry.discover_in(Cloud::Azure, &request, &roster).await.unwrap();
    assert_eq!(scoped.items.len(), 1);
    assert_eq!(scoped.items[0].engine, engine_ids::POSTGRES);
    assert_eq!(
        registry
            .discover_in(Cloud::Azure, &request, &culprit_portable_roster::builtin_roster())
            .await
            .unwrap()
            .items
            .len(),
        2
    );
}
#[derive(Default)]
struct Cache(Mutex<Option<Vec<u8>>>);
impl MetricsCache for Cache {
    fn read(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap().clone()
    }
    fn write(&self, bytes: &[u8]) {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
    }
}
struct Metrics {
    name: &'static str,
    resolves: AtomicUsize,
    reads: AtomicUsize,
}
#[async_trait]
impl MetricsProvider for Metrics {
    fn name(&self) -> &str {
        self.name
    }
    fn recognizes(&self, _: &CloudConnection) -> bool {
        true
    }
    async fn resolve(&self, _: &CloudConnection) -> Result<Value> {
        self.resolves.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"opaque":"native-metadata"}))
    }
    async fn read(&self, metadata: &Value, start: f64, end: f64) -> Result<culprit_model::cloud::CloudSignals> {
        assert_eq!(metadata["opaque"], "native-metadata");
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(culprit_model::cloud::CloudSignals {
            provider: culprit_model::cloud::CloudProvider::Azure,
            service: "fixture".into(),
            resource: "fixture".into(),
            tier: None,
            start: metrics::iso(start),
            end: metrics::iso(end),
            period_seconds: metrics::period_for(end - start),
            series: vec![],
            episodes: vec![],
            summary: String::new(),
            notes: vec![],
            fetched_at: metrics::iso(end),
        })
    }
}

#[tokio::test]
async fn cached_and_fresh_reads_sample_the_same_whole_second_window() {
    let provider = Arc::new(Metrics { name: "fixture", resolves: AtomicUsize::new(0), reads: AtomicUsize::new(0) });
    let services = CloudServices::default().with_metrics_provider(provider.clone());
    let cache = Cache::default();
    let connection = test_support::connection("fixture", engine_ids::SQLITE, "external-provider", None);
    let end = chrono::Utc::now().timestamp() as f64 - 60.0;
    let start = end - 3.0 * 3600.0;
    let fresh = services.signals(&cache, &connection, start + 0.1, end + 0.9, false).await.unwrap();
    assert_eq!(fresh.period_seconds, 60);
    let hit = services.signals(&cache, &connection, start, end, false).await.unwrap();
    assert_eq!(hit, fresh);
    assert_eq!(provider.reads.load(Ordering::SeqCst), 1);

    let longer = services.signals(&cache, &connection, start + 0.9, end + 1.1, false).await.unwrap();
    assert_eq!(longer.period_seconds, 300);
    assert_eq!(provider.reads.load(Ordering::SeqCst), 2);
    assert_eq!(provider.resolves.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn only_current_cache_entries_supply_resource_metadata_or_measurements() {
    let provider = Arc::new(Metrics { name: "fixture", resolves: AtomicUsize::new(0), reads: AtomicUsize::new(0) });
    let services = CloudServices::default().with_metrics_provider(provider.clone());
    let cache = Cache::default();
    let connection = test_support::connection("fixture", engine_ids::SQLITE, "external-provider", None);
    let end = chrono::Utc::now().timestamp() as f64 - 60.0;
    let read = || services.signals(&cache, &connection, end - 3600.0, end, false);
    let fresh = read().await.unwrap();
    let current: Value = serde_json::from_slice(&cache.read().unwrap()).unwrap();
    let mut missing = current.clone();
    missing.as_object_mut().unwrap().remove("assessment_version").unwrap();
    let mut foreign = current.clone();
    foreign["assessment_version"] = 0.into();
    let mut incomplete = current;
    incomplete.as_object_mut().unwrap().remove("fetches").unwrap();
    for invalid in [missing, foreign, incomplete] {
        cache.write(&serde_json::to_vec(&invalid).unwrap());
        let expected_reads = provider.reads.load(Ordering::SeqCst) + 1;
        let refreshed = read().await.unwrap();
        assert_eq!(refreshed, fresh);
        let hit = read().await.unwrap();
        assert_eq!(hit, refreshed);
        assert_eq!(provider.resolves.load(Ordering::SeqCst), expected_reads);
        assert_eq!(provider.reads.load(Ordering::SeqCst), expected_reads);
    }
}

#[tokio::test]
async fn injected_roles_are_independent_and_cached_metadata_is_owned_by_the_metrics_provider() {
    let discoveries = Arc::new(AtomicUsize::new(0));
    let first = Arc::new(Metrics { name: "first", resolves: AtomicUsize::new(0), reads: AtomicUsize::new(0) });
    let services = CloudServices::default()
        .with_discovery_provider(Arc::new(Discovery(discoveries.clone())))
        .with_metrics_provider(first.clone());
    let cache = Cache::default();
    let connection = test_support::connection("fixture", engine_ids::SQLITE, "external-provider", None);
    let end = chrono::Utc::now().timestamp() as f64;
    let start = end - 3600.0;
    services.signals(&cache, &connection, start, end, false).await.unwrap();
    services.signals(&cache, &connection, start, end, false).await.unwrap();
    assert_eq!(first.resolves.load(Ordering::SeqCst), 1);
    assert_eq!(first.reads.load(Ordering::SeqCst), 1);
    assert_eq!(discoveries.load(Ordering::SeqCst), 0);
    services
        .discover_in(
            Cloud::Azure,
            &DiscoveryRequest { terms: vec!["fixture".into()], regions: vec![] },
            &culprit_portable_roster::builtin_roster(),
        )
        .await
        .unwrap();
    assert_eq!(discoveries.load(Ordering::SeqCst), 1);
    let second = Arc::new(Metrics { name: "second", resolves: AtomicUsize::new(0), reads: AtomicUsize::new(0) });
    CloudServices::default()
        .with_metrics_provider(second.clone())
        .signals(&cache, &connection, start, end, false)
        .await
        .unwrap();
    assert_eq!(second.resolves.load(Ordering::SeqCst), 1);
    assert_eq!(second.reads.load(Ordering::SeqCst), 1);
}
