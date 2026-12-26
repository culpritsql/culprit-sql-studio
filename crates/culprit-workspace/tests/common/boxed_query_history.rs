//! Controlled boxed native history is sealed through the real Outbox/warehouse corpus helpers.
//! No copied database GUID, fake replica role, or production cost qualification is supplied here.

use culprit_core::telemetry::{
    CollectionDescription, ExportedRecord, SourceCompletion, SourceObservation, TelemetryRecord,
};
use culprit_model::{
    CaptureIdentity,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_mssql::query_store::page_server_reads::PageServerProperty;
use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics};
use culprit_protocol::query_definitions::NativeDefinitionIdentity;
use culprit_protocol::{
    NativeReadContext, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry, SourcePartition,
};

pub(crate) fn boxed_query_history_evidence() -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let mut case = crate::capture_fixtures::page_server_reads::page_server_read_evidence_cases()
        .into_iter()
        .find(|case| case.name == "single_fragment_with_definitions")
        .unwrap();
    case.source.target = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "owned-history",
        "native-instance.invalid",
        1433,
        None,
    )
    .into();
    case.source.source = culprit_mssql::read_sources::query_store::QUERY_STORE.id.into();
    let owner = NativeReadContext {
        target: case.source.target.clone(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("native-machine").qualified("kind", "sql-server-network-machine"),
                native: NativeIdentity::new("native-machine\\NATIVE").qualified("kind", "sql-server-instance"),
            }),
            epoch: Some(digest(b"controlled native recovery and process epoch")),
        },
        observed_from: "2020-01-01T08:00:00.123456789Z".into(),
        observed_until: "2020-01-01T08:00:00.123456789Z".into(),
        database_writable: Some(false),
    };
    let SourceObservation::QueryHistory(history) = &mut case.source.observation else { unreachable!() };
    history.acquisition_owner = Some(Box::new(owner));
    history.population_catalog = None;
    history.population_binding = QueryHistoryPopulationBinding::Unknown;
    history.dimensions.remove("replica_group_id");
    history.native_properties.insert(
        PageServerReadAvailability::PROPERTY.into(),
        PageServerReadAvailability::NotApplicable.native_property().into(),
    );
    history.native_properties.insert("runtime_replica_dimension".into(), "true".into());
    let query_id = case
        .records
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::QueryDefinition(row) => Some(row.identity.definition_id(&case.source).unwrap()),
            _ => None,
        })
        .unwrap();
    let plan_id = case
        .records
        .iter()
        .find_map(|row| match row {
            TelemetryRecord::PlanDefinition(row) => Some(row.identity.definition_id(&case.source).unwrap()),
            _ => None,
        })
        .unwrap();
    // Every native definition/reference is constructed under this original logical namespace before sealing.
    for record in &mut case.records {
        match record {
            TelemetryRecord::QueryDefinition(row) => row.id = row.identity.definition_id(&case.source).unwrap(),
            TelemetryRecord::PlanDefinition(row) => {
                row.id = row.identity.definition_id(&case.source).unwrap();
                row.query_definition_id = Some(row.identity.query.definition_id(&case.source).unwrap());
            }
            TelemetryRecord::QueryRuntime(row) => {
                row.key.references.query.as_mut().unwrap().definition_id = Some(query_id.clone());
                row.key.references.plan.as_mut().unwrap().definition_id = Some(plan_id.clone());
                row.executions = culprit_model::Counter::new(9_007_199_254_740_993);
                row.page_server_reads = Some(Box::new(PageServerReadStatistics {
                    availability: PageServerReadAvailability::NotApplicable,
                    ..Default::default()
                }));
            }
            _ => unreachable!(),
        }
    }
    let mut completed = case.source.query_history().unwrap().clone();
    completed.acquisition_owner.as_mut().unwrap().observed_until = "2020-01-01T08:00:01.123456789Z".into();
    completed.population_catalog = Some(culprit_protocol::runtime_population::NativeRuntimePopulationCatalog {
        membership: culprit_model::workload::RuntimePopulationMembership::ObservedWindow {
            from: culprit_model::UtcInstant::parse(&completed.interval.from).unwrap(),
            until: culprit_model::UtcInstant::parse(&completed.interval.until).unwrap(),
        },
        source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
        partitioned: true,
        requires_selection: false,
        populations: vec![culprit_protocol::runtime_population::NativeRuntimePopulation {
            identity: NativeIdentity::new("1"),
            native_properties: [("replica_group_id".into(), "1".into())].into(),
        }],
    });
    completed.population_binding = QueryHistoryPopulationBinding::Dimensions {
        bindings: vec![QueryHistoryPopulationBindingEntry {
            population: NativeIdentity::new("1"),
            qualifiers: [("replica_group_id".into(), "1".into())].into(),
        }],
    };
    completed.dimensions.insert("replica_group_id".into(), vec!["1".into()]);
    let source = case.source.completed(SourceCompletion::QueryHistory(Box::new(completed))).unwrap().unwrap();
    let capture = CaptureIdentity { observation_id: "controlled-boxed-original".into(), revision: None };
    for row in &case.records {
        let original = ExportedRecord::new_in(
            &case.source,
            &capture,
            row.clone(),
            roster.require(&case.source.target.engine()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            ExportedRecord::new_in(
                &source,
                &capture,
                original.record.clone(),
                roster.require(&source.target.engine()).unwrap()
            )
            .unwrap(),
            original
        );
    }
    (source, case.records)
}
