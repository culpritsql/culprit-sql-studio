use super::*;
use culprit_model::Secret;
use culprit_model::{
    AuthKind,
    error::{Error, ErrorCode, FailureClass, Result},
    t,
};
use culprit_portable_roster::engine_ids;
use std::{collections::VecDeque, sync::Mutex};

#[derive(Default)]
struct Fake {
    aws: Mutex<VecDeque<Result<Value>>>,
    graph: Mutex<VecDeque<Result<Value>>>,
    arm: Mutex<VecDeque<Result<Value>>>,
    aws_calls: Mutex<Vec<Vec<String>>>,
    graph_calls: Mutex<Vec<Option<String>>>,
    arm_calls: Mutex<Vec<String>>,
}
impl AwsTransport for Fake {
    async fn aws(&self, args: &[String]) -> Result<Value> {
        self.aws_calls.lock().unwrap().push(args.to_vec());
        self.aws.lock().unwrap().pop_front().expect("Unexpected AWS request")
    }
}
impl AzureTransport for Fake {
    async fn graph(&self, _query: &str, token: Option<&str>) -> Result<Value> {
        self.graph_calls.lock().unwrap().push(token.map(str::to_string));
        self.graph.lock().unwrap().pop_front().unwrap_or_else(|| Ok(json!({"data":[]})))
    }
    async fn token(&self) -> Result<Secret> {
        Ok("test-bearer".into())
    }
    async fn arm(&self, url: &str, token: &Secret) -> Result<Value> {
        assert_eq!(token.expose_secret(), "test-bearer");
        self.arm_calls.lock().unwrap().push(url.into());
        self.arm.lock().unwrap().pop_front().expect("Unexpected ARM request")
    }
}
fn identity() -> Result<Value> {
    Ok(json!({"Account":"123456789012"}))
}
fn instance(i: usize) -> Value {
    json!({"DBInstanceIdentifier":format!("server-{i}"),"Engine":"postgres","DBName":format!("db-{i}"),
        "Endpoint":{"Address":format!("host-{i}.rds.amazonaws.com"),"Port":5432}})
}
fn sql(i: usize) -> Value {
    json!({"server":format!("server-{i}"),"database":format!("db-{i}"),"location":"west","resourceGroup":"rg","subscriptionId":"s"})
}
fn deadline() -> Instant {
    Instant::now() + SEARCH_TIMEOUT
}

#[tokio::test]
async fn an_azure_roster_without_supported_resources_returns_an_empty_inventory() {
    let fake = Fake::default();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap();
    let result = azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
    assert!(result.items.is_empty());
    assert!(result.warnings.is_empty());
    assert!(!result.has_more);
    assert!(fake.graph_calls.lock().unwrap().is_empty());
    assert!(fake.arm_calls.lock().unwrap().is_empty());
}
fn region() -> Vec<String> {
    vec!["us-east-1".into()]
}

#[tokio::test]
async fn inventory_marks_excluded_rds_matches_and_unknown_databases_but_skips_known_nonmatches() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    for (database, incomplete) in [(Some("orders"), true), (None, true), (Some("other"), false)] {
        let fake = Fake::default();
        let mut reader = json!({
            "DBClusterIdentifier": "cluster", "Engine": "aurora-mysql",
            "ReaderEndpoint": "cluster-reader.rds.amazonaws.com", "Port": 3306,
        });
        if let Some(database) = database {
            reader["DatabaseName"] = json!(database);
        }
        let admitted = json!({
            "DBInstanceIdentifier": "server", "Engine": "postgres", "DBName": "orders",
            "Endpoint": {"Address": "server.rds.amazonaws.com", "Port": 5432},
        });
        fake.aws.lock().unwrap().extend([
            identity(),
            Ok(json!({"DBInstances":[admitted]})),
            Ok(json!({"DBClusters":[reader]})),
        ]);
        let result = aws_with(&fake, &region(), &["orders".into()], deadline(), DiscoveryScope::Inventory(&roster))
            .await
            .unwrap();
        assert_eq!(result.has_more, incomplete, "database={database:?}");
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].engine, engine_ids::POSTGRES);
        assert!(result.warnings.is_empty());
    }
}

#[tokio::test]
async fn inventory_treats_the_children_of_an_excluded_azure_flexible_server_as_unknown() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let sql = json!({"server": "sql-other", "database": "other", "location":"west","resourceGroup":"rg","subscriptionId":"s"});
    let server = json!({
        "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforMySQL/flexibleServers/mysql-other",
        "name": "mysql-other", "type":"microsoft.dbformysql/flexibleservers", "location":"west",
        "resourceGroup":"rg","subscriptionId":"s","state":"Ready",
    });
    for include_flexible in [false, true] {
        let fake = Fake::default();
        let servers = if include_flexible { vec![server.clone()] } else { vec![] };
        fake.graph.lock().unwrap().extend([Ok(json!({"data":[sql]})), Ok(json!({"data":servers}))]);
        let result =
            azure_with(&fake, &["orders".into()], deadline(), DiscoveryScope::Inventory(&roster)).await.unwrap();
        assert!(result.items.is_empty());
        assert_eq!(result.has_more, include_flexible);
        assert!(result.warnings.is_empty());
        assert_eq!(fake.graph_calls.lock().unwrap().len(), 2);
        assert!(fake.arm_calls.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn discovery_keeps_matching_endpoints_owned_by_different_engines_or_accounts() {
    let roster = culprit_portable_roster::builtin_roster();
    let azure = Fake::default();
    let original = sql(0);
    let mut other_account = original.clone();
    other_account["subscriptionId"] = json!("another-subscription");
    azure
        .graph
        .lock()
        .unwrap()
        .extend([Ok(json!({"data": [original, other_account, original]})), Ok(json!({"data": []}))]);
    let result = azure_with(&azure, &[], deadline(), DiscoveryScope::Inventory(&roster)).await.unwrap();
    let accounts: Vec<_> = result.items.iter().map(|row| row.subscription.as_str()).collect();
    assert_eq!(accounts, ["s", "another-subscription"]);
    assert_eq!(result.items[0].host, result.items[1].host);
    assert!(!result.has_more);

    let aws = Fake::default();
    let original = instance(0);
    let mut other_engine = original.clone();
    other_engine["Engine"] = json!("mysql");
    let mut repeated = original.clone();
    repeated["Endpoint"]["Address"] = json!("HOST-0.RDS.AMAZONAWS.COM");
    aws.aws.lock().unwrap().extend([
        identity(),
        Ok(json!({"DBInstances":[original, other_engine, repeated]})),
        Ok(json!({"DBClusters":[]})),
    ]);
    let result = aws_with(&aws, &region(), &[], deadline(), DiscoveryScope::Inventory(&roster)).await.unwrap();
    let engines: Vec<_> = result.items.iter().map(|row| row.engine.clone()).collect();
    assert_eq!(engines, [engine_ids::POSTGRES, engine_ids::MYSQL]);
    assert_eq!(result.items[0].host, result.items[1].host);
    assert!(!result.has_more);
}

#[tokio::test]
async fn aws_stops_after_one_bounded_page_when_twenty_matches_are_available() {
    let fake = Fake::default();
    fake.aws.lock().unwrap().extend([
        identity(),
        Ok(json!({"DBInstances":(0..PAGE_SIZE).map(instance).collect::<Vec<_>>(),"NextToken":"later"})),
    ]);
    let result = aws_with(
        &fake,
        &region(),
        &[],
        deadline(),
        DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap();
    assert_eq!(result.items.len(), DISCOVERY_LIMIT);
    assert!(result.has_more && result.warnings.is_empty());
    let calls = fake.aws_calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "Remaining instances, clusters and regions must not be fetched");
    assert!(calls[1].windows(2).any(|p| p == ["--max-items", "50"]));
    assert!(calls[1].windows(2).any(|p| p == ["--page-size", "50"]));
}

/// AWS lists a database before it has an address. Someone who looks for it learns why it isn't there to choose.
#[tokio::test]
async fn aws_databases_without_an_address_are_named_when_the_search_asks_for_them() {
    let mut creating = instance(1);
    creating.as_object_mut().unwrap().remove("Endpoint");
    let mut unnamed = instance(2);
    unnamed["Endpoint"] = json!({"Port": 5432});
    let mut other_engine = creating.clone();
    other_engine["Engine"] = json!("oracle-ee");
    let cluster = json!({"DBClusterIdentifier":"cluster-3","Engine":"aurora-postgresql","DatabaseName":"db-3"});
    let mut without_reader = cluster.clone();
    without_reader["DBClusterIdentifier"] = json!("cluster-4");
    without_reader["Endpoint"] = json!("cluster-4.abc123.us-east-1.rds.amazonaws.com");
    let mut only_readers = cluster.clone();
    only_readers["DBClusterIdentifier"] = json!("cluster-5");
    only_readers["ReaderEndpoint"] = json!("cluster-5.ro-abc123.us-east-1.rds.amazonaws.com");
    let roster = culprit_portable_roster::builtin_roster();
    for (terms, found, warnings) in [
        (vec![], vec!["cluster-4", "cluster-5-reader", "server-9"], vec!["server-1 and server-2", "cluster-3"]),
        (vec!["server-2".into()], vec![], vec!["server-2"]),
        (vec!["db-3".into()], vec!["cluster-4", "cluster-5-reader"], vec!["cluster-3"]),
        (vec!["cluster-5".into()], vec!["cluster-5-reader"], vec![]),
        (vec!["server-9".into()], vec!["server-9"], vec![]),
    ] {
        let fake = Fake::default();
        fake.aws.lock().unwrap().extend([
            identity(),
            Ok(json!({"DBInstances":[creating, unnamed, other_engine, instance(9)]})),
            Ok(json!({"DBClusters":[cluster, without_reader, only_readers]})),
        ]);
        let result = aws_with(&fake, &region(), &terms, deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
        assert_eq!(result.items.iter().map(|row| row.server.as_str()).collect::<Vec<_>>(), found, "{terms:?}");
        let readers = result.items.iter().find(|row| row.server == "cluster-5-reader");
        assert!(readers.is_none_or(|row| row.host == only_readers["ReaderEndpoint"]), "{terms:?}");
        let named = |databases: &&str| t!("engine.discover.no_address", databases = *databases);
        assert_eq!(result.warnings, warnings.iter().map(named).collect::<Vec<_>>(), "{terms:?}");
        assert_eq!(result.has_more, !warnings.is_empty(), "{terms:?}");
        let refused = result.require_complete_inventory().err();
        assert_eq!(refused.and_then(|error| error.hint), (!warnings.is_empty()).then(|| result.warnings.join("\n")));
    }
}

#[tokio::test]
async fn aws_search_can_find_a_match_in_the_ten_thousandth_record() {
    let fake = Fake::default();
    fake.aws.lock().unwrap().push_back(identity());
    for page in 0..200 {
        let mut value = json!({"DBInstances":(page*PAGE_SIZE..(page+1)*PAGE_SIZE).map(instance).collect::<Vec<_>>()});
        if page < 199 {
            value["NextToken"] = format!("page-{}", page + 1).into();
        }
        fake.aws.lock().unwrap().push_back(Ok(value));
    }
    fake.aws.lock().unwrap().push_back(Ok(json!({"DBClusters":[]})));
    let result = aws_with(
        &fake,
        &region(),
        &["db-9999".into()],
        deadline(),
        DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap();
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].database, "db-9999");
    assert!(!result.has_more && result.warnings.is_empty());
    let calls = fake.aws_calls.lock().unwrap();
    assert_eq!(calls.len(), 202);
    assert!(calls[2].iter().any(|s| s == "--starting-token=page-1"));
}

#[tokio::test]
async fn repeated_tokens_preserve_partial_results_instead_of_looping() {
    let fake = Fake::default();
    fake.aws.lock().unwrap().extend([
        identity(),
        Ok(json!({"DBInstances":[instance(1)],"NextToken":"same"})),
        Ok(json!({"DBInstances":[instance(1)],"NextToken":"same"})),
        Ok(json!({"DBClusters":[]})),
    ]);
    let result = aws_with(
        &fake,
        &region(),
        &[],
        deadline(),
        DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap();
    assert_eq!(result.items.len(), 1, "Resources must be deduplicated");
    assert!(result.has_more && result.warnings[0].contains("repeated"));
}

#[tokio::test]
async fn azure_follows_graph_tokens_and_stops_without_loading_flexible_servers() {
    let fake = Fake::default();
    fake.graph.lock().unwrap().extend([
        Ok(json!({"data":[sql(999)],"$skipToken":"sql-page-2"})),
        Ok(json!({"data":(0..PAGE_SIZE).map(sql).collect::<Vec<_>>()})),
    ]);
    let result =
        azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()))
            .await
            .unwrap();
    assert_eq!(result.items.len(), DISCOVERY_LIMIT);
    assert!(result.has_more && result.warnings.is_empty());
    assert_eq!(*fake.graph_calls.lock().unwrap(), vec![None, Some("sql-page-2".into())]);
    assert!(fake.arm_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_missing_azure_continuation_is_reported_and_preserves_collected_rows() {
    let fake = Fake::default();
    fake.graph.lock().unwrap().push_back(Ok(json!({"data":[sql(1)],"resultTruncated":"true"})));
    let result =
        azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()))
            .await
            .unwrap();
    assert_eq!(result.items.len(), 1);
    assert!(result.has_more && result.warnings[0].contains("continuation"));
}

const SERVER: &str = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-demo";
fn flexible() -> Value {
    json!({"id":SERVER,"name":"pg-demo","type":"microsoft.dbforpostgresql/flexibleservers",
        "location":"west","resourceGroup":"rg","subscriptionId":"s","entra":"Enabled","state":"Ready"})
}
static ALTERNATE: EngineId = EngineId::from_static("alternate-owner");

fn alternate_roster(also_builtin: bool) -> Roster {
    let builtin = culprit_portable_roster::builtin_roster();
    let pg = builtin.require(&engine_ids::POSTGRES).unwrap().spec();
    let alternate: &'static Profile = Box::leak(Box::new(Profile { id: &ALTERNATE, ..*pg }));
    Roster::new([alternate].into_iter().chain(also_builtin.then_some(pg)), &[]).unwrap()
}

#[tokio::test]
async fn discovery_policy_follows_the_admitted_resource_owner_and_skips_hidden_databases() {
    let roster = alternate_roster(false);
    let fake = Fake::default();
    fake.graph.lock().unwrap().push_back(Ok(json!({"data":[flexible()]})));
    let names = json!({"value":[{"name":"postgres"},{"name":"azure_sys"},{"name":"orders"}]});
    fake.arm.lock().unwrap().extend([Ok(names.clone()), Ok(names)]);
    let result = azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
    assert_eq!(*fake.arm_calls.lock().unwrap(), [format!("{MANAGEMENT}{SERVER}/databases?api-version=2024-08-01")]);
    assert_eq!(result.items.len(), 1);
    let row = &result.items[0];
    assert_eq!(row.engine, ALTERNATE);
    assert_eq!(row.host, "pg-demo.postgres.database.azure.com");
    assert_eq!(row.database, "orders");
    assert_eq!(row.auth, AuthKind::ENTRA);
    assert!(!result.has_more);
}

#[tokio::test]
async fn discovery_policy_never_picks_the_first_of_two_azure_owners() {
    let roster = alternate_roster(true);
    let fake = Fake::default();
    fake.graph.lock().unwrap().push_back(Ok(json!({"data":[flexible()]})));
    fake.arm.lock().unwrap().extend([Ok(json!({"value":[]})), Ok(json!({"value":[]}))]);
    let result = azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
    assert!(result.items.is_empty());
    assert!(result.has_more);
    assert!(fake.arm_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn discovery_policy_uses_rds_tags_only_when_one_owner_claims_them() {
    for ambiguous in [false, true] {
        let roster = alternate_roster(ambiguous);
        let fake = Fake::default();
        let mut writer = instance(1);
        writer["Endpoint"]["Address"] = json!("writer.abc123.us-east-1.rds.amazonaws.com");
        writer["IAMDatabaseAuthenticationEnabled"] = json!(true);
        fake.aws.lock().unwrap().extend([
            identity(),
            Ok(json!({"DBInstances":[writer]})),
            Ok(json!({"DBClusters":[{
                "DBClusterIdentifier":"cluster", "Engine":"Aurora-PostgreSQL",
                "Endpoint":"cluster.abc123.us-east-1.rds.amazonaws.com", "Port":5432,
            }]})),
        ]);
        let result = aws_with(&fake, &region(), &[], deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
        assert_eq!(result.has_more, ambiguous);
        if ambiguous {
            assert!(result.items.is_empty());
        } else {
            assert_eq!(result.items.len(), 2);
            assert!(result.items.iter().all(|row| row.engine == ALTERNATE));
            assert_eq!(result.items[0].auth, AuthKind::AWS_IAM);
            assert_eq!(result.items[1].auth, AuthKind::PASSWORD);
        }
    }
}

#[tokio::test]
async fn discovery_policy_keeps_administrator_lookup_and_default_host_with_the_declaring_owner() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.DBforMySQL/flexibleServers/orders";
    let mut server = flexible();
    server["type"] = json!("Microsoft.DBforMySQL/flexibleServers");
    server["name"] = json!("orders");
    server["id"] = json!(id);
    for (administrators, auth) in [(vec![], AuthKind::PASSWORD), (vec![json!({"name":"reader"})], AuthKind::ENTRA)] {
        let fake = Fake::default();
        fake.graph.lock().unwrap().push_back(Ok(json!({"data":[server]})));
        fake.arm
            .lock()
            .unwrap()
            .extend([Ok(json!({"value":administrators})), Ok(json!({"value":[{"name":"mysql"},{"name":"shop"}]}))]);
        let result = azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&roster)).await.unwrap();
        assert_eq!(
            *fake.arm_calls.lock().unwrap(),
            [
                format!("{MANAGEMENT}{id}/administrators?api-version=2023-12-30"),
                format!("{MANAGEMENT}{id}/databases?api-version=2023-12-30"),
            ]
        );
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].host, "orders.mysql.database.azure.com");
        assert_eq!(result.items[0].database, "shop");
        assert_eq!(result.items[0].auth, auth);
        assert!(!result.has_more);
    }
}

#[tokio::test]
async fn flexible_server_and_database_pages_reach_later_matches() {
    let fake = Fake::default();
    let next = format!("{MANAGEMENT}{SERVER}/databases?api-version=2024-08-01&$skiptoken=second");
    fake.graph.lock().unwrap().extend([
        Ok(json!({"data":[]})),
        Ok(json!({"data":[],"$skipToken":"servers-2"})),
        Ok(json!({"data":[flexible()]})),
    ]);
    fake.arm.lock().unwrap().extend([
        Ok(json!({"value":[{"name":"postgres"},{"name":"other"}],"nextLink":next})),
        Ok(json!({"value":[{"name":"needle"}]})),
    ]);
    let result = azure_with(
        &fake,
        &["needle".into()],
        deadline(),
        DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap();
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].database, "needle");
    assert_eq!(result.items[0].auth, AuthKind::ENTRA);
    assert!(!result.has_more);
    assert_eq!(fake.graph_calls.lock().unwrap().len(), 3);
    assert_eq!(fake.arm_calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_foreign_continuation_never_receives_the_bearer_token() {
    let fake = Fake::default();
    fake.graph.lock().unwrap().extend([Ok(json!({"data":[]})), Ok(json!({"data":[flexible()]}))]);
    fake.arm
        .lock()
        .unwrap()
        .push_back(Ok(json!({"value":[{"name":"found"}],"nextLink":"https://attacker.invalid/databases"})));
    let result =
        azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()))
            .await
            .unwrap();
    assert_eq!(result.items.len(), 1);
    assert!(result.has_more && !result.warnings.is_empty());
    assert_eq!(fake.arm_calls.lock().unwrap().len(), 1);
}

#[test]
fn continuation_validation_rejects_other_collections_and_authorities() {
    let original = format!("{MANAGEMENT}{SERVER}/databases?api-version=2024-08-01");
    for next in [
        "http://management.azure.com/x",
        "https://management.azure.com.evil.invalid/x",
        "https://user@management.azure.com/x",
        "https://management.azure.com:443/x",
        "https://management.azure.com/other/databases",
        "//attacker.invalid/x",
    ] {
        assert!(arm_next(&original, next.into()).is_err(), "{next}");
    }
    assert!(arm_next(&original, format!("{SERVER}/databases?$skiptoken=a")).is_ok());
    assert!(Cursor::default().advance(Some("x".repeat(MAX_CURSOR + 1))).is_err());
}

#[tokio::test]
async fn exhausted_budgets_launch_no_more_work_and_keep_partial_status() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut search = Search::new(&[], deadline(), DiscoveryScope::Preview(&roster));
    search.success = true;
    search.requests = MAX_REQUESTS;
    let touched = std::sync::atomic::AtomicBool::new(false);
    assert!(
        search
            .request(async {
                touched.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await
            .is_err()
    );
    assert!(!touched.load(std::sync::atomic::Ordering::SeqCst));
    let result = search.finish().unwrap();
    assert!(result.has_more && !result.warnings.is_empty());
    let roster = culprit_portable_roster::builtin_roster();
    assert!(
        Search::new(&[], Instant::now(), DiscoveryScope::Preview(&roster)).request(async { Ok(()) }).await.is_err()
    );
}

#[tokio::test]
async fn failed_sources_do_not_become_an_empty_complete_inventory() {
    let fake = Fake::default();
    fake.aws.lock().unwrap().extend([
        identity(),
        Err(Error::new(ErrorCode::PermissionDenied, "No RDS permission")),
        Err(Error::new(ErrorCode::PermissionDenied, "No cluster permission")),
    ]);
    assert!(
        aws_with(
            &fake,
            &region(),
            &[],
            deadline(),
            DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster())
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn an_empty_aws_page_with_a_cursor_does_not_end_the_search() {
    let fake = Fake::default();
    fake.aws.lock().unwrap().extend([
        identity(),
        Ok(json!({"DBInstances":[],"NextToken":"second"})),
        Ok(json!({"DBInstances":[instance(4)]})),
        Ok(json!({"DBClusters":[]})),
    ]);
    let result = aws_with(
        &fake,
        &region(),
        &[],
        deadline(),
        DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()),
    )
    .await
    .unwrap();
    assert_eq!(result.items[0].database, "db-4");
    assert!(!result.has_more);
}

#[tokio::test]
async fn known_servers_remain_available_when_their_database_listing_is_denied() {
    let fake = Fake::default();
    fake.graph.lock().unwrap().extend([Ok(json!({"data":[]})), Ok(json!({"data":[flexible()]}))]);
    fake.arm.lock().unwrap().push_back(Err(Error::new(ErrorCode::PermissionDenied, "Cannot list databases")));
    let result =
        azure_with(&fake, &[], deadline(), DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster()))
            .await
            .unwrap();
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].database, "postgres");
    assert_eq!(result.items[0].auth, AuthKind::ENTRA);
    assert!(result.has_more && !result.warnings.is_empty());
}

#[test]
fn database_case_is_preserved_and_provider_sized_pages_are_enforced() {
    let server: FlexibleServer = serde_json::from_value(flexible()).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let mut search = Search::new(&[], deadline(), DiscoveryScope::Preview(&roster));
    let profile = roster.require(&engine_ids::POSTGRES).unwrap().spec();
    let azure = profile.azure_discovery().unwrap();
    search.accept([
        flexible_database(&server, profile, azure, "Reports".into(), true).unwrap(),
        flexible_database(&server, profile, azure, "reports".into(), true).unwrap(),
    ]);
    assert_eq!(search.result.items.len(), 2, "Distinct PostgreSQL databases must not collapse");
    assert!(graph_entries(&json!({"data":vec![Value::Null;PAGE_SIZE+1]})).is_err());
    let original = format!("{MANAGEMENT}{SERVER}/databases?api-version=2024-08-01");
    assert!(
        arm_next(&original, format!("{MANAGEMENT}{}/databases?$skiptoken=next", SERVER.to_ascii_lowercase())).is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn an_inflight_request_has_a_deadline() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut search = Search::new(&[], deadline(), DiscoveryScope::Preview(&roster));
    let error = search
        .request(async {
            tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
            Ok(())
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);
    assert_eq!(search.requests, 1);
}

// What a search says when it can't finish, word for word: its messages come from locales/en.json.
#[tokio::test(start_paused = true)]
async fn a_search_that_cannot_finish_says_why_in_english() {
    assert_eq!(
        validate_terms(&["a b".into()]).unwrap_err().message,
        "Use up to 16 search terms of 1–64 letters, digits, hyphens, underscores or dots"
    );
    assert_eq!(
        aws_rds(
            &crate::test_support::aws(),
            &["nowhere".into()],
            &[],
            DiscoveryScope::Preview(&culprit_portable_roster::builtin_roster())
        )
        .await
        .unwrap_err()
        .message,
        "Use at most 100 AWS region codes, such as us-east-1 or eu-central-1"
    );
    let said = |result: Result<Option<String>>| result.unwrap_err().message;
    assert_eq!(said(cursor(&json!({ "t": 1 }), "t")), "The cloud returned an unreadable continuation token");
    assert_eq!(entries(&json!({}), "data").unwrap_err().message, "The cloud returned an unreadable inventory page");
    assert_eq!(
        graph_entries(&json!({ "data": vec![Value::Null; PAGE_SIZE + 1] })).unwrap_err().message,
        "Azure exceeded the requested inventory page size"
    );
    assert_eq!(
        said(graph_cursor(&json!({ "data": [], "resultTruncated": true }))),
        "Azure truncated the inventory without a continuation token; refine the search"
    );
    assert_eq!(
        arm_next(&format!("{SERVER}/databases"), "https://example.com/x".into()).unwrap_err().message,
        "Azure returned a continuation outside the requested resource collection"
    );
    let mut cursor = Cursor::default();
    cursor.advance(Some("a".into())).unwrap();
    assert_eq!(
        cursor.advance(Some("a".into())).unwrap_err().message,
        "The cloud returned an invalid or repeated continuation token"
    );
    let roster = culprit_portable_roster::builtin_roster();
    let mut search = Search::new(&[], Instant::now(), DiscoveryScope::Preview(&roster));
    assert_eq!(
        search.request(async { Ok(()) }).await.unwrap_err().message,
        "Discovery reached its search budget; narrow the search or choose specific regions"
    );
    search.success = true;
    assert_eq!(search.finish().unwrap().warnings, ["Discovery reached its search budget; more matches may exist"]);
    let roster = culprit_portable_roster::builtin_roster();
    let mut search = Search::new(&[], deadline(), DiscoveryScope::Preview(&roster));
    let slow = search.request(async {
        tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
        Ok(())
    });
    assert_eq!(
        slow.await.unwrap_err().message,
        "Cloud discovery timed out; narrow the search or choose specific regions"
    );
}

#[tokio::test]
async fn arm_rejections_keep_existing_guidance_and_typed_http_facts() {
    use crate::{CloudHttp, JsonReply};
    use culprit_model::error::HttpFailure;
    use std::sync::Arc;

    struct RejectedArm {
        status: u16,
        failure: HttpFailure,
    }

    #[async_trait::async_trait]
    impl CloudHttp for RejectedArm {
        async fn get_bearer(&self, _: &str, _: &Secret, _: u64) -> Result<JsonReply> {
            Ok(JsonReply { status: self.status, json: json!("private response") })
        }

        async fn get_bearer_observed(
            &self,
            url: &str,
            token: &Secret,
            max_bytes: u64,
        ) -> Result<(JsonReply, HttpFailure)> {
            Ok((self.get_bearer(url, token, max_bytes).await?, self.failure))
        }
    }

    for (status, failure) in [
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: Some(23) }),
        (503, HttpFailure::Server),
    ] {
        let mut cloud = crate::test_support::azure();
        cloud.http = Arc::new(RejectedArm { status, failure });
        let error = cloud.arm("https://management.azure.com/synthetic", &"fixture".into()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::QueryFailed);
        assert_eq!(error.message, t!("engine.discover.arm_failed"));
        assert_eq!(error.hint, Some(t!("engine.discover.arm_failed_hint")));
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
    }
}
