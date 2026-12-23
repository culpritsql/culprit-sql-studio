//! Which parameter a table type belongs to.
use crate::plan_cache::definitions::MssqlCurrentTypeSchemaExt;
use crate::test_support::type_schema::{retained, schema};
use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

#[test]
fn current_association_requires_the_original_exact_parameter_and_two_part_type_name() {
    let definition = retained();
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
    let mut definition = retained();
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
