//! A cached plan with a table parameter, and the type that the parameter has now.
use crate::plan_cache::definitions::{MssqlCachedPayload, MssqlModuleParameters, MssqlRetainedPlanDefinition};
use crate::plan_cache::runtime::CachedStatementContext;
use crate::reads::AnyRow;
use culprit_model::Counter;
use culprit_model::plan::{DefinitionPayload, REDACTION_VERSION, digest};
use culprit_model::workload::StatementOrigin;
use culprit_mssql_portable::plan::{
    MssqlCatalogIndexColumn, MssqlCurrentTableType, MssqlCurrentTypeColumn, MssqlCurrentTypeIndex,
    MssqlCurrentTypeModule, MssqlCurrentTypeParameter, MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus,
    MssqlObjectIdentity,
};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

pub fn schema() -> MssqlCurrentTypeSchema {
    MssqlCurrentTypeSchema {
        observed_at: "2026-11-19T12:00:00.1234567Z".into(),
        status: MssqlCurrentTypeSchemaStatus::Available,
        missing_right: None,
        module: Some(MssqlCurrentTypeModule {
            identity: MssqlObjectIdentity {
                database_id: 7,
                object_id: 1001,
                created_without_offset: "2026-11-14T12:00:00.003".into(),
            },
            schema: "dbo".into(),
            name: "consume".into(),
            modified_without_offset: "2026-11-19T11:00:00.007".into(),
        }),
        parameters: vec![MssqlCurrentTypeParameter { parameter_id: 1, name: "@Rows".into(), user_type_id: 257 }],
        types: vec![MssqlCurrentTableType {
            schema_id: 1,
            user_type_id: 257,
            schema: "dbo".into(),
            name: "RowsType".into(),
            backing_object: MssqlObjectIdentity {
                database_id: 7,
                object_id: 2001,
                created_without_offset: "2026-11-19T11:00:00.003".into(),
            },
            modified_without_offset: "2026-11-19T11:00:00.007".into(),
            memory_optimized: true,
            columns: vec![MssqlCurrentTypeColumn {
                column_id: 1,
                name: "München".into(),
                user_type_id: 231,
                system_type_id: 231,
                type_schema: "sys".into(),
                type_name: "nvarchar".into(),
                max_length: 128,
                precision: 0,
                scale: 0,
                nullable: false,
                identity: false,
                computed: false,
                collation: Some("Latin1_General_100_BIN2".into()),
            }],
            indexes: vec![MssqlCurrentTypeIndex {
                index_id: 2,
                name: "ix_rows".into(),
                type_code: 7,
                native_type: "NONCLUSTERED HASH".into(),
                unique: false,
                primary_key: false,
                unique_constraint: false,
                disabled: false,
                hypothetical: false,
                columns: vec![MssqlCatalogIndexColumn {
                    index_column_id: 1,
                    column_id: 1,
                    name: "München".into(),
                    key_ordinal: 0,
                    descending: false,
                    included: false,
                }],
            }],
        }],
    }
}

fn payload(text: &str) -> MssqlCachedPayload {
    MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(text.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(text.as_bytes()).into()),
        payload: DefinitionPayload::Available {
            text: text.into(),
            sha256: culprit_model::Digest::sha256(text.as_bytes()),
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        },
    }
}

/// The row as the archive takes it.
pub fn masked() -> MssqlRetainedPlanDefinition {
    let mut row = retained();
    row.mask_texts(culprit_mssql_portable::PROFILE.grammar());
    row
}

pub fn retained() -> MssqlRetainedPlanDefinition {
    MssqlRetainedPlanDefinition {
        current_type_schema: None,
        relational_input_proof: None,
        parameter_context_proof: None,
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0200".into(),
                sql_handle: "0x0300".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-11-14T12:00:00".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        statement: payload("SELECT value FROM @Rows WHERE value = 9264"),
        module_parameters: Some(MssqlModuleParameters {
            database_id: 7,
            object_id: 1001,
            module_number: 1,
            sql_handle: "0x0300".into(),
            table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
        }),
        statement_executions: Some(Counter::new(9_007_199_254_740_993)),
        last_start_without_offset: None,
        database_last_query_plan_stats: Some(true),
        batch_plan: payload(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT value FROM @Rows WHERE value = 9264" /></Statements></Batch></BatchSequence></ShowPlanXML>"#,
        ),
    }
}
