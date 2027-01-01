//! Independent native compiler and original Query Store definition selections retain their own capture proofs.
use super::{CollectionDescription, SourceObservation, TelemetryRecord};
use culprit_model::Counter;
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    time::TelemetryInterval,
    workload::StatementOrigin,
};
use culprit_mssql::query_store::compilation::MssqlQueryCompilation;
use culprit_mssql_portable::reports::compilation::QueryStoreStatementBinding;
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};
use culprit_protocol::{
    CollectionTarget, QueryHistoryDescription, QueryHistoryPopulationBinding, QueryIdGeneration, SourcePartition,
};

pub struct CompilationDefinitionCase {
    pub name: &'static str,
    pub baseline: (CollectionDescription, Vec<TelemetryRecord>),
    pub current: (CollectionDescription, Vec<TelemetryRecord>),
    pub definitions: Option<(CollectionDescription, Vec<TelemetryRecord>)>,
    pub binding: Option<QueryStoreStatementBinding>,
    pub expensive_directive: bool,
}

/// Below the report's 512 characters, over the warehouse's 1024 bytes.
/// Each distinct column still fits the 128-byte decoded identifier bound.
pub fn short_unicode_select() -> String {
    let stem = "界".repeat(39);
    let columns = ('a'..='i').map(|suffix| format!("[{stem}_{suffix}] AS {suffix}")).collect::<Vec<_>>().join(",");
    format!("SELECT {columns} FROM dbo.orders")
}

pub fn compilation_definition_evidence_cases() -> Vec<CompilationDefinitionCase> {
    [
        "matched",
        "no_companion",
        "ordinary_statement",
        "cheap_directive",
        "native_zero",
        "native_large_count",
        "endpoint_alias",
        "missing_namespace",
        "changed_namespace",
        "changed_context",
        "reused_query_number",
        "restricted_sql",
        "monitoring",
        "internal",
        "unknown_origin",
        "short_unicode_sql",
        "own_server",
        "restored_own_server",
        "own_server_hides_its_state",
    ]
    .into_iter()
    .map(case)
    .collect()
}

fn case(name: &'static str) -> CompilationDefinitionCase {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let [mut baseline, mut current] = crate::capture_fixtures::compilation_intervals::compilation_interval_evidence();
    native(&mut baseline.1[0]).compilations = Counter::new(10);
    native(&mut current.1[0]).compilations = Counter::new(12);
    native(&mut current.1[0]).average_duration_us = 1_000_000.0;
    let mut definitions = definitions(&current);
    let mut binding = Some(QueryStoreStatementBinding::Matched);
    let mut expensive_directive = true;
    match name {
        "matched" => {}
        "no_companion" => {
            binding = None;
            expensive_directive = false;
        }
        "ordinary_statement" => {
            let sql = "SELECT id FROM dbo.original_compile_input WHERE tenant_id=81724";
            let value = definition(&mut definitions.1[0]);
            value.source_text_bytes = Some((sql.encode_utf16().count() * 2).to_string());
            value.sql = DefinitionPayload::sql_with_grammar(
                sql,
                roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
            );
            expensive_directive = false;
        }
        "cheap_directive" => {
            native(&mut current.1[0]).average_duration_us = 1_000.0;
            expensive_directive = false;
        }
        "native_zero" => {
            native(&mut current.1[0]).compilations = Counter::new(0);
            native(&mut current.1[0]).average_duration_us = 0.0;
            expensive_directive = false;
        }
        "native_large_count" => {
            native(&mut current.1[0]).compilations = Counter::new(9_007_199_254_740_993);
            native(&mut current.1[0]).average_duration_us = 1_000.0;
            expensive_directive = false;
        }
        "endpoint_alias" => {
            database(&mut definitions.0).location = culprit_model::DatabaseLocation::Server {
                host: "another-original-route.invalid".into(),
                port: 1433,
                instance: None,
            };
        }
        "missing_namespace" => {
            database(&mut current.0).incarnation = None;
            binding = Some(QueryStoreStatementBinding::SourceUnverified);
            expensive_directive = false;
        }
        "changed_namespace" => {
            database(&mut definitions.0).incarnation = Some("another-original-native-query-store".into());
            binding = Some(QueryStoreStatementBinding::SourceChanged);
            expensive_directive = false;
        }
        "changed_context" | "reused_query_number" => {
            let identity = &mut definition(&mut definitions.1[0]).identity;
            let (field, value) = if name == "changed_context" {
                ("context_settings_id", "6")
            } else {
                ("initial_compile_at", "2020-01-01T07:00:00Z")
            };
            identity.qualifiers.insert(field.into(), value.into());
            binding = Some(QueryStoreStatementBinding::NotObserved);
            expensive_directive = false;
        }
        "restricted_sql" => {
            definition(&mut definitions.1[0]).sql =
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
            expensive_directive = false;
        }
        "monitoring" => {
            let value = definition(&mut definitions.1[0]);
            value.origin = StatementOrigin::CulpritMonitoring;
            value.monitoring_template_id = Some(digest(b"original-compiler-monitoring-template"));
            expensive_directive = false;
        }
        "internal" | "unknown_origin" => {
            definition(&mut definitions.1[0]).origin =
                if name == "internal" { StatementOrigin::EngineInternal } else { StatementOrigin::Unknown };
            expensive_directive = false;
        }
        "short_unicode_sql" => {
            let sql = format!("{} OPTION(RECOMPILE)", short_unicode_select());
            assert!(sql.chars().count() < 512 && sql.len() > 1024);
            let value = definition(&mut definitions.1[0]);
            value.source_text_bytes = Some((sql.encode_utf16().count() * 2).to_string());
            value.sql = DefinitionPayload::sql_with_grammar(
                &sql,
                roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
            );
        }
        "own_server" | "restored_own_server" | "own_server_hides_its_state" => {
            // It was restarted between the two reads. Query Store and its numbers stay.
            on_own_server(&mut baseline, "2020-01-01T05:00:00Z");
            on_own_server(&mut current, "2020-01-01T12:00:30Z");
            database(&mut definitions.0).incarnation = None;
            let SourceObservation::QueryHistory(history) = &mut definitions.0.observation else { panic!() };
            history.query_ids = state_of_database("as it is now");
            if name == "restored_own_server" {
                history.query_ids = state_of_database("before a restore");
                binding = Some(QueryStoreStatementBinding::SourceChanged);
                expensive_directive = false;
            }
            if name == "own_server_hides_its_state" {
                native(&mut current.1[0]).query_ids = QueryIdGeneration::Unknown { refusal: None };
                binding = Some(QueryStoreStatementBinding::SourceUnverified);
                expensive_directive = false;
            }
        }
        _ => unreachable!(),
    }
    for record in &mut definitions.1 {
        let value = definition(record);
        value.id = value.identity.definition_id(&definitions.0).unwrap();
    }
    CompilationDefinitionCase {
        name,
        baseline,
        current,
        definitions: (name != "no_companion").then_some(definitions),
        binding,
        expensive_directive,
    }
}

fn state_of_database(name: &str) -> QueryIdGeneration {
    QueryIdGeneration::Known { id: digest(name.as_bytes()) }
}

/// Outside Azure SQL Database, the target has no ID, so each row says which state of the database its query is from. The
/// capture names the server that answered.
fn on_own_server(capture: &mut (CollectionDescription, Vec<TelemetryRecord>), started_at: &str) {
    database(&mut capture.0).incarnation = None;
    let member = SharedResourceIdentity {
        engine: culprit_mssql::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("own-server"),
        native: NativeIdentity::new("MSSQLSERVER"),
    };
    capture.0.partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some(started_at.into()) };
    native(&mut capture.1[0]).query_ids = state_of_database("as it is now");
}

fn definitions(
    current: &(CollectionDescription, Vec<TelemetryRecord>),
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut source = current.0.clone();
    source.source = "original-query-store-definitions".into();
    source.observation = SourceObservation::QueryHistory(QueryHistoryDescription {
        recording: culprit_protocol::IntervalRecording::Throughout,
        query_ids: QueryIdGeneration::InTarget,
        acquisition_owner: None,
        interval: TelemetryInterval {
            native_id: "independent-runtime-history".into(),
            from: "2020-01-01T07:00:00Z".into(),
            until: "2020-01-01T08:00:00Z".into(),
        },
        population_catalog: None,
        population_binding: QueryHistoryPopulationBinding::Unknown,
        waits: None,
        unlisted: vec![],
        dimensions: Default::default(),
        native_properties: Default::default(),
    });
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlQueryCompilation(native),
    )) = &operational(&current.1[0]).body
    else {
        panic!()
    };
    let sql = "SELECT id FROM dbo.original_compile_input WHERE tenant_id=81724 OPTION(RECOMPILE)";
    let record = TelemetryRecord::QueryDefinition(QueryDefinition {
        id: native.identity.definition_id(&source).unwrap(),
        identity: native.identity.clone(),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        variant_family: None,
        context: [("set_options".into(), "00000000000000FB".into())].into(),
        context_available: true,
        source_text_bytes: Some((sql.encode_utf16().count() * 2).to_string()),
        sql: DefinitionPayload::sql_with_grammar(
            sql,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        ),
    });
    (source, vec![record])
}

fn operational(record: &TelemetryRecord) -> &culprit_core::Observation {
    let TelemetryRecord::Operational(value) = record else { panic!() };
    value
}
fn native(record: &mut TelemetryRecord) -> &mut MssqlQueryCompilation {
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlQueryCompilation(value),
            )),
        ..
    }) = record
    else {
        panic!()
    };
    value
}
fn definition(record: &mut TelemetryRecord) -> &mut QueryDefinition {
    let TelemetryRecord::QueryDefinition(value) = record else { panic!() };
    value
}
fn database(source: &mut CollectionDescription) -> &mut culprit_model::DatabaseIdentity {
    let CollectionTarget::Database(value) = &mut source.target else { panic!() };
    value
}
