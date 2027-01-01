use super::{LiveLockWait, LiveReply, bind_live};
use crate::ProviderReadObservation;
use culprit_core::telemetry::NativeDataset;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::{ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting};
use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};

#[test]
fn retained_catalog_binding_keeps_qualified_identity_and_exact_non_null_gauges() {
    use culprit_core::{Observation, ObservationBody, telemetry::TelemetryRecord};
    use culprit_model::{Counter, NativeIdentity};
    use culprit_mysql_knowledge::catalog::{CatalogRow, Kind};
    let identity = NativeIdentity::new(r#"["orders"]"#).qualified("schema", "warehouse");
    let table = CatalogRow::Table {
        name: "orders".into(),
        engine: Some("InnoDB".into()),
        row_estimate: Some(Counter::new(9_007_199_254_740_993)),
        data_bytes: Some(Counter::new(0)),
        index_bytes: None,
        has_pk: Some(true),
    };
    let row = Kind::Tables
        .retained_row("warehouse", &table, |column| {
            Ok(match column {
                "name" => Some("orders".into()),
                "engine" => Some("InnoDB".into()),
                "has_pk" => Some("1".into()),
                "table_type" => Some("BASE TABLE".into()),
                _ => None,
            })
        })
        .unwrap();
    let bound = TelemetryRecord::from_catalog(Kind::Tables.source(), row).unwrap();
    assert!(bound.is_valid());
    let TelemetryRecord::Operational(Observation { body: ObservationBody::CatalogCounters(bound), .. }) = bound else {
        panic!("expected native catalog counters")
    };
    assert_eq!(bound.catalog.identity, identity);
    assert_eq!(bound.counters.counters.len(), 2);
    assert_eq!(bound.counters.counters[0].value.integer(), Some(9_007_199_254_740_993));
    assert_eq!(bound.counters.counters[1].value.integer(), Some(0));
}

#[test]
fn retained_routine_binding_keeps_native_namespaces_without_definition_text() {
    use culprit_core::telemetry::{ObjectDefinitionFact, TelemetryRecord};
    use culprit_mysql_knowledge::catalog::{CatalogRow, Kind};
    let bind = |routine_type: &str| {
        let routine = CatalogRow::Routine {
            name: "summarize_orders".into(),
            routine_type: routine_type.into(),
            data_type: None,
            security_type: None,
            deterministic: None,
            sql_data_access: None,
        };
        let row = Kind::Objects
            .retained_row("warehouse", &routine, |column| {
                Ok(match column {
                    "name" => Some("summarize_orders".into()),
                    "routine_type" => Some(routine_type.into()),
                    _ => None,
                })
            })
            .unwrap();
        let TelemetryRecord::ObjectDefinition(record) =
            TelemetryRecord::from_catalog(Kind::Objects.source(), row).unwrap()
        else {
            panic!("expected native routine definition metadata")
        };
        let ObjectDefinitionFact::NativeCatalog(catalog) = record.fact else {
            panic!("expected native catalog identity")
        };
        assert!(catalog.definition.is_none());
        assert!(!catalog.properties.contains_key("routine_definition"));
        record.key
    };
    assert_ne!(bind("PROCEDURE"), bind("FUNCTION"));
}

#[test]
fn retained_digest_definition_without_text_has_no_origin_or_template() {
    use culprit_core::telemetry::{
        CollectionDescription, PagedSnapshotDescription, SnapshotDataset, SourceObservation,
    };
    use culprit_model::workload::StatementOrigin;
    use culprit_model::{
        DatabaseIdentity, NativeQueryIdentity, SourceContinuity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_mysql_knowledge::digest_history::{DigestDefinition, MYSQL_DIGEST_SOURCE};
    use culprit_protocol::SourcePartition;

    let identity = NativeQueryIdentity {
        query_id: "0123456789abcdef0123456789abcdef".into(),
        qualifiers: [("schema".into(), "shop".into())].into(),
    };
    let observed_from = "2020-01-01T00:00:00Z";
    let source = CollectionDescription {
        target: DatabaseIdentity::server(culprit_mysql_knowledge::ID, "shop", "fixture.invalid", 3306, None).into(),
        partition: SourcePartition::Target,
        source: MYSQL_DIGEST_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::StatementDefinitions,
            observed_from: observed_from.into(),
            sources: vec![MYSQL_DIGEST_SOURCE.into()],
        }),
    };
    for (bytes, reason) in [(None, PayloadUnavailable::Missing), (Some("1025"), PayloadUnavailable::Oversized)] {
        let sql = DefinitionPayload::Unavailable { reason };
        let bound = DigestDefinition {
            identity: identity.clone(),
            sql: sql.clone(),
            source_text_bytes: bytes.map(str::to_owned),
        }
        .bind(&source)
        .unwrap();
        assert!(bound.is_valid());
        assert_eq!(bound.sql, sql);
        assert_eq!(bound.origin, StatementOrigin::Unknown);
        assert!(bound.monitoring_template_id.is_none());
        assert_eq!(bound.source_text_bytes.as_deref(), bytes);
    }
}

#[test]
fn native_instance_profiles_bind_only_their_own_retained_datasets() {
    use crate::mysql::captures::bind_mysql_instance;
    use culprit_core::telemetry::{SnapshotDataset, TelemetryCollection};
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
    use culprit_mysql_knowledge::{reads::InstanceRead, resource_discovery::DiscoveredInstance};
    let identity = SharedResourceIdentity {
        engine: culprit_mysql_knowledge::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        native: NativeIdentity::new("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    };
    let request =
        culprit_protocol::ResourceDiscoveryRequest { kind: SharedResourceKind::Instance, budget: Default::default() };
    for (reads, expected) in [
        (
            vec![InstanceRead::NativeFailures, InstanceRead::SessionMemory, InstanceRead::GroupReplication],
            vec![
                SnapshotDataset::NativeFailures,
                SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::SessionMemory)),
                SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)),
            ],
        ),
        (
            vec![InstanceRead::Galera, InstanceRead::ThreadPool],
            [MysqlDataset::Galera, MysqlDataset::ThreadPool]
                .map(|dataset| SnapshotDataset::Native(NativeDataset::Mysql(dataset)))
                .into(),
        ),
    ] {
        let at = "2026-11-13T10:00:00.123456Z";
        let bound = bind_mysql_instance(
            &request,
            DiscoveredInstance { identity: identity.clone(), reads, observed_at: at.into() },
        )
        .unwrap();
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].identity, identity);
        assert_eq!(bound[0].observed_at, at);
        assert_eq!(bound[0].collections, expected.into_iter().map(TelemetryCollection::Snapshot).collect::<Vec<_>>(),);
    }
}

#[test]
fn catalog_change_binding_keeps_the_native_date_and_trigger_parent() {
    use culprit_model::events::{EventAction, EventKind, EventSource, EventTable};
    use culprit_mysql_knowledge::catalog::{CatalogChange, CatalogChangeKind};

    let change = CatalogChange {
        kind: CatalogChangeKind::Trigger { table: EventTable::new("sales", "Orders"), name: "OrderAudit".into() },
        at: "2020-02-02T15:00:00Z".into(),
    };
    let event = culprit_core::ChangeEvent::from_catalog_change(change.into_event());
    assert_eq!(event.id, "code:orderaudit:2020-02-02T15:00:00Z");
    assert_eq!(event.kind, EventKind::Code);
    assert_eq!(event.source, EventSource::Database);
    assert_eq!(event.action, Some(EventAction::Created));
    assert_eq!(event.table, Some(EventTable::new("sales", "Orders")));
    assert_eq!(event.object.as_deref(), Some("OrderAudit"));
    assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was created");
}

#[test]
fn live_binding_builds_the_blocking_graph_from_the_settled_native_rows() {
    let owner = culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let sessions = serde_json::from_value(serde_json::json!([
        {"id":"17", "state":"idle in transaction", "transaction_ms":1000.0},
        {"id":"23", "state":"active", "wait":"table lock", "waiting_on_lock":true, "blocked_by":"17"}
    ]))
    .unwrap();
    let live = bind_live(
        owner,
        LiveReply {
            taken_at: "2026-03-04T12:00:00Z".into(),
            sessions,
            notes: vec![],
            lock_waits: vec![LiveLockWait {
                session: "23".into(),
                mode: Some("X".into()),
                resource: Some("TABLE".into()),
                object: Some("shop.orders".into()),
                index: None,
            }],
            transactions: vec![],
            wait_counts: vec![("Lock".into(), 1)],
            session_actions: vec![],
        },
    );
    assert_eq!(live.waits[0].tasks, Some(1.0));
    assert!(live.session_action_route.is_none());
    let blocking = live.blocking.unwrap();
    assert_eq!(blocking.chains[0].head, "17");
    assert_eq!(blocking.chains[0].lock.as_ref().unwrap().object.as_deref(), Some("shop.orders"));
}

#[test]
fn mysql_reader_receipts_keep_absolute_work_and_abandon_unsettled_callbacks() {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    for (finish, expected) in
        [(true, ProviderReaderDisposition::Quiescent), (false, ProviderReaderDisposition::Abandoned)]
    {
        let read =
            ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe).unwrap();
        let operation = read.operation().unwrap();
        let context = operation.context();
        context.complete_reader_coverage();
        let receipt = culprit_mysql_host::observe(&context).unwrap().reader_started(engine);
        let recorder = culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar());
        let template = recorder.begin("SELECT private_control_canary");
        recorder.finish(
            template.as_deref(),
            std::time::Duration::ZERO,
            &culprit_read::ReadProgress::default(),
            &Default::default(),
        );
        let work = recorder.snapshot().unwrap();
        (receipt.checkpoint)(2, Some(work.clone()));
        (receipt.checkpoint)(2, Some(work));
        if finish {
            (receipt.settle)(SourceShutdown::Quiescent);
        } else {
            drop(receipt.settle);
        }
        let _ = operation.source_finished(
            &Ok::<(), culprit_model::error::Error>(()),
            ProviderReadDisposition::NotStarted,
            Ok(()),
        );
        let attempt = read.finish(Ok(()));
        let summary = attempt.acquisition().unwrap();
        assert_eq!(summary.readers.len(), 1);
        assert!(!serde_json::to_string(summary).unwrap().contains("private_control_canary"));
        assert_eq!(summary.readers[0].queries, Some(2));
        assert_eq!(summary.readers[0].setup_accounting, ProviderSetupAccounting::IncludedInReaderWork);
        assert_eq!(summary.readers[0].disposition, expected);
        assert_eq!(summary.coverage == ProviderReadCoverage::Complete, finish);
    }
}
