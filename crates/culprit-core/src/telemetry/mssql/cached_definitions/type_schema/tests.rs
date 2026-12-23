use culprit_mssql::plan_cache::definitions::MssqlCurrentTypeSchemaExt;
use culprit_mssql_portable::plan::MssqlCurrentTypeSchemaStatus;
use culprit_mssql_portable::plan::{MssqlCatalogIndexColumn, MssqlObjectIdentity};
use culprit_mssql_portable::plan::{
    MssqlCurrentTableType, MssqlCurrentTypeColumn, MssqlCurrentTypeIndex, MssqlCurrentTypeModule,
    MssqlCurrentTypeParameter, MssqlCurrentTypeSchema,
};
use culprit_portable_roster::BuiltinPlanExt;

pub(crate) fn schema() -> MssqlCurrentTypeSchema {
    MssqlCurrentTypeSchema {
        observed_at: "2026-11-19T12:00:00.1234567Z".into(),
        status: MssqlCurrentTypeSchemaStatus::Available,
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

#[test]
fn current_association_requires_the_original_exact_parameter_and_two_part_type_name() {
    let definition = super::super::retained_tests::retained();
    let current = schema();
    assert!(current.is_valid_for(&definition.context, definition.module_parameters.as_ref()));
    for case in ["missing", "parameter", "case", "one-part", "type", "schema", "database", "module", "sql-token"] {
        let mut original = definition.module_parameters.clone();
        match case {
            "missing" => original = None,
            "parameter" => {
                let original = original.as_mut().unwrap();
                let data_type = original.table_parameters.remove("@Rows").unwrap();
                original.table_parameters.insert("@Other".into(), data_type);
            }
            "case" => {
                let original = original.as_mut().unwrap();
                let data_type = original.table_parameters.remove("@Rows").unwrap();
                original.table_parameters.insert("@rows".into(), data_type);
            }
            "one-part" => {
                original.as_mut().unwrap().table_parameters.get_mut("@Rows").unwrap().remove(0);
            }
            "type" => original.as_mut().unwrap().table_parameters.get_mut("@Rows").unwrap()[1] = "Other".into(),
            "schema" => original.as_mut().unwrap().table_parameters.get_mut("@Rows").unwrap()[0] = "other".into(),
            "database" => original.as_mut().unwrap().database_id = 8,
            "module" => original.as_mut().unwrap().object_id = 1002,
            _ => original.as_mut().unwrap().sql_handle = "0x0301".into(),
        };
        assert!(!current.is_valid_for(&definition.context, original.as_ref()), "{case}");
    }
}

#[test]
fn a_current_schema_does_not_rewrite_or_supply_original_declarations() {
    let mut definition = super::super::retained_tests::retained();
    let original = definition.module_parameters.clone();
    definition.current_type_schema = Some(schema());
    assert!(definition.is_valid());
    assert_eq!(definition.module_parameters, original);
    definition.module_parameters = None;
    assert!(!definition.is_valid());
    definition.current_type_schema =
        Some(MssqlCurrentTypeSchema::unavailable(schema().observed_at, MssqlCurrentTypeSchemaStatus::NotCollected));
    assert!(definition.is_valid());
}

#[test]
fn saved_companion_preserves_valid_current_schema_and_refuses_invalid_context() {
    let mut plan = culprit_portable_roster::BuiltinPlan::new(crate::plan::plan_fixture(
        culprit_portable_roster::engine_ids::MSSQL,
    ))
    .unwrap();
    plan.set_current_type_schema(Some(Box::new(schema()))).unwrap();
    let encoded = serde_json::to_value(&plan).unwrap();
    let decoded: culprit_portable_roster::BuiltinPlan = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(decoded.mssql_facts(), plan.mssql_facts());
    for case in ["empty-types", "partial-unavailable"] {
        let mut invalid = encoded.clone();
        let schema = &mut invalid["native"]["facts"]["current_type_schema"];
        match case {
            "empty-types" => schema["types"] = serde_json::json!([]),
            _ => schema["status"] = "restricted".into(),
        }
        assert!(serde_json::from_value::<culprit_portable_roster::BuiltinPlan>(invalid).is_err(), "{case}");
    }
}
