use crate::ID;
use crate::plan_cache::definitions::{MssqlCachedDefinition, MssqlCachedPayload, MssqlModuleParameters};
use crate::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};
use crate::plan_capture::{CachedInputContext, PlanInputOrigin, parse_cached_statement};
use crate::request_work::original::redact_showplan_payload_in;
use culprit_model::plan::{DefinitionPayload, digest};
use culprit_model::workload::StatementOrigin;
use culprit_model::{Counter, EngineId, ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(in crate::plan_capture) const HASH: &str = "0x0123456789ABCDEF";
const SQL: &str = "SELECT * FROM @Rows";

fn context() -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
            plan_handle: "0x0102".into(),
            sql_handle: "0x0304".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2026-11-14T12:00:00.003".into(),
            plan_generation: "2".into(),
        },
        database_id: 7,
        query_hash: Some(HASH.into()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: Some(Counter::new(SQL.len() as u64 * 2)),
        source_text_complete: true,
    }
}

pub(in crate::plan_capture) fn statement(hash: &str, cost: u32, actual: bool) -> String {
    let runtime = if actual {
        r#"<RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation>"#
    } else {
        ""
    };
    format!(
        r#"<StmtSimple StatementText="{SQL}" QueryHash="{hash}" StatementSubTreeCost="{cost}"><QueryPlan>
        <RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="{cost}">
        {runtime}<TableScan><Object Table="[@Rows]" /></TableScan></RelOp>
        <QueryTimeStats ElapsedTime="0" CpuTime="0" /></QueryPlan></StmtSimple>"#
    )
}

pub(in crate::plan_capture) fn document(statements: &str) -> String {
    format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements>{statements}</Statements></Batch></BatchSequence></ShowPlanXML>"
    )
}

fn sql_payload(raw: &str) -> MssqlCachedPayload {
    payload(raw, DefinitionPayload::sql_with_grammar(raw, culprit_mssql_portable::PROFILE.grammar()))
}

fn plan_payload(raw: &str) -> MssqlCachedPayload {
    payload(raw, redact_showplan_payload_in(raw, culprit_mssql_portable::PROFILE.grammar()))
}

fn payload(raw: &str, payload: DefinitionPayload) -> MssqlCachedPayload {
    let value = MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(raw.as_bytes()).into()),
        payload,
    };
    assert!(value.is_valid());
    value
}

pub(in crate::plan_capture) fn cached(xml: &str) -> MssqlCachedDefinition {
    let context = context();
    MssqlCachedDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        query_plan_hash: None,
        statement: sql_payload(SQL),
        estimated_plan: plan_payload(xml),
        module_parameters: Some(MssqlModuleParameters {
            database_id: context.database_id,
            object_id: 1001,
            module_number: 1,
            sql_handle: context.identity.sql_handle.clone(),
            table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
        }),
        context,
    }
}

#[test]
fn cached_statement_parser_refuses_malformed_xml_independently_of_redaction() {
    let good = document(&statement(HASH, 1, false));
    let definition = cached(&good);
    let inputs = || CachedInputContext {
        statement: &definition.context,
        module_parameters: definition.module_parameters.as_ref(),
        text: Some(SQL),
        origin: PlanInputOrigin::StoredRedacted { proof: None },
    };
    assert!(parse_cached_statement(&good, inputs()).is_ok());
    let refused = parse_cached_statement("<ShowPlanXML><broken>", inputs()).unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    assert_eq!(refused.message, "Could not read the SQL Server plan XML: unexpected end of input");
}

#[test]
fn raw_native_namespace_requires_valid_database_read_context() {
    let definition = cached(&document(&statement(HASH, 1, false)));
    let mut reversed = crate::plan_capture::fixture::test_read_context("app");
    reversed.observed_until = "2026-11-14T11:59:59Z".into();
    let mut shared = crate::plan_capture::fixture::test_read_context("app");
    shared.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("controlled-fixture"),
        native: NativeIdentity::new("instance"),
    });
    shared.partition = SourcePartition::Target;
    assert!(shared.is_valid());
    let mut foreign = crate::plan_capture::fixture::test_read_context("app");
    let CollectionTarget::Database(database) = &mut foreign.target else { panic!() };
    database.engine = EngineId::from_static("foreign-engine");
    let DefinitionPayload::Available { text, .. } = &definition.estimated_plan.payload else { panic!() };
    for read in [reversed, shared, foreign] {
        assert!(
            parse_cached_statement(
                text,
                CachedInputContext {
                    statement: &definition.context,
                    module_parameters: definition.module_parameters.as_ref(),
                    text: Some(SQL),
                    origin: PlanInputOrigin::OriginalNative { read: Some(&read) },
                },
            )
            .is_err()
        );
    }
}

/// A whole server has no database of its own. Its read says in which one the statement ran, and that one names the inputs.
#[test]
fn a_plan_after_the_poll_of_a_server_belongs_to_the_database_it_ran_in() {
    let definition = cached(&document(&statement(HASH, 1, false)));
    let database = crate::plan_capture::fixture::test_read_context("app");
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &database.partition else { panic!() };
    let mut server = database.clone();
    server.target = CollectionTarget::Shared(member.clone());
    let belongs_to = |origin| {
        let inputs = CachedInputContext {
            statement: &definition.context,
            module_parameters: definition.module_parameters.as_ref(),
            text: Some(SQL),
            origin,
        };
        inputs.checked_statement().map(|checked| match checked.origin {
            culprit_mssql_portable::plan::StatementOrigin::Original { namespace } => {
                namespace.map(|namespace| namespace.database.to_owned())
            }
            culprit_mssql_portable::plan::StatementOrigin::StoredRedacted { .. } => panic!("nobody stored it"),
        })
    };
    let app = Some("app".to_owned());
    assert_eq!(belongs_to(PlanInputOrigin::OriginalNative { read: Some(&database) }).unwrap(), app);
    assert_eq!(belongs_to(PlanInputOrigin::OriginalOnServer { read: &server, database: "app" }).unwrap(), app);
    assert!(belongs_to(PlanInputOrigin::OriginalNative { read: Some(&server) }).is_err());
    assert!(belongs_to(PlanInputOrigin::OriginalOnServer { read: &database, database: "app" }).is_err());
}

/// A pool runs no statement, and it never answers for a database.
#[test]
fn a_capture_names_a_statement_only_for_a_database_or_a_server() {
    let definition = cached(&document(&statement(HASH, 1, false)));
    let database = crate::plan_capture::fixture::test_read_context("app");
    let SourcePartition::InstanceLocal { member: Some(server), .. } = &database.partition else { panic!() };
    let pool = SharedResourceIdentity { kind: SharedResourceKind::Pool, ..server.clone() };
    let of_the_pool = SourcePartition::InstanceLocal { member: Some(pool.clone()), epoch: Some("start".into()) };
    let [server, pool] = [server.clone(), pool].map(CollectionTarget::Shared);
    for (target, partition, names_it) in [
        (&database.target, &database.partition, true),
        (&server, &database.partition, true),
        (&pool, &of_the_pool, false),
        (&database.target, &of_the_pool, false),
    ] {
        let inputs = CachedInputContext {
            statement: &definition.context,
            module_parameters: definition.module_parameters.as_ref(),
            text: Some(SQL),
            origin: PlanInputOrigin::OriginalCapture { target, partition },
        };
        assert_eq!(inputs.checked_statement().is_ok(), names_it, "{target:?} {partition:?}");
    }
}
