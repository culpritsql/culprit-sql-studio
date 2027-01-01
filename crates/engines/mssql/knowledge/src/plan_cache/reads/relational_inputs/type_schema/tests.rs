use super::fixture::{body, read, row, with_body};
use super::*;
use crate::row::{Val, replace};
use culprit_mssql_portable::plan::{
    MAX_MSSQL_CURRENT_TYPE_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEXES,
    MAX_MSSQL_CURRENT_TYPE_PARAMETERS, MAX_MSSQL_CURRENT_TYPES, MssqlCurrentTypeSchemaStatus,
};
use serde_json::{Value, json};

#[test]
fn current_schema_keeps_native_type_ids_units_nullable_collation_and_hash_key_zero() {
    let row = row();
    let schema = read(&row);
    assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Available);
    assert_eq!(schema.observed_at, "2026-11-19T12:00:00.1234567Z");
    assert_eq!(schema.parameters[0].name, "@Rows");
    assert_eq!(schema.types[0].backing_object.object_id, 2001);
    assert_eq!(schema.types[0].columns[0].max_length, 128);
    assert_eq!(schema.types[0].columns[0].name, "München");
    assert_eq!(schema.types[0].indexes[0].type_code, 7);
    assert_eq!(schema.types[0].indexes[0].columns[0].key_ordinal, 0);
    let mut native = body(&row);
    native["types"][0]["columns"][0]["collation"] = Value::Null;
    native["types"][0]["columns"][0]["max_length"] = (-1).into();
    native["types"][0]["columns"][0]["nullable"] = true.into();
    let schema = read(&with_body(&row, native));
    assert_eq!(schema.types[0].columns[0].collation, None);
    assert_eq!(schema.types[0].columns[0].max_length, -1);
    assert!(schema.types[0].columns[0].nullable);
}

#[test]
fn restricted_uncollected_and_changed_metadata_never_publish_partial_success() {
    let row = row();
    for (visible, right) in [(Val::Int(0), Some("VIEW DEFINITION")), (Val::Null, None)] {
        let schema = read(&replace(&row, &[("current_type_visibility", visible)]));
        assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Restricted);
        assert_eq!(schema.missing_right.as_deref(), right, "the right, only if the server says that it's missing");
        assert!(schema.types.is_empty());
    }
    let context = crate::plan_cache::reads::cached_statements::context(&row).unwrap();
    assert!(decode(&row, &context, None).unwrap().is_none());
    let mut original = crate::plan_cache::reads::relational_inputs::parameters(&row, &context).unwrap().unwrap();
    let mut scalar_or_local = original.clone();
    scalar_or_local.table_parameters.clear();
    assert!(decode(&row, &context, Some(&scalar_or_local)).unwrap().is_none());
    original.table_parameters.get_mut("@Rows").unwrap().remove(0);
    assert_eq!(
        decode(&row, &context, Some(&original)).unwrap().unwrap().status,
        MssqlCurrentTypeSchemaStatus::NotCollected
    );
    for pointer in ["/module", "/parameters", "/types", "/parameters/0/name", "/types/0/schema", "/types/0/name"] {
        let mut native = body(&row);
        *native.pointer_mut(pointer).unwrap() = match pointer {
            "/module" => Value::Null,
            "/parameters" | "/types" => json!([]),
            "/parameters/0/name" => "@Other".into(),
            _ => "other".into(),
        };
        let schema = read(&with_body(&row, native));
        assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Changed, "{pointer}");
        assert!(schema.module.is_none());
        assert!(schema.types.is_empty());
    }
}

#[test]
fn each_server_overflow_witness_withdraws_the_complete_context_without_a_prefix() {
    let row = row();
    for (pointer, limit) in [
        ("/parameters", MAX_MSSQL_CURRENT_TYPE_PARAMETERS),
        ("/types", MAX_MSSQL_CURRENT_TYPES),
        ("/types/0/columns", MAX_MSSQL_CURRENT_TYPE_COLUMNS),
        ("/types/0/indexes", MAX_MSSQL_CURRENT_TYPE_INDEXES),
        ("/types/0/indexes/0/columns", MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS),
    ] {
        let mut native = body(&row);
        *native.pointer_mut(pointer).unwrap() = Value::Array(vec![json!({}); limit + 1]);
        let schema = read(&with_body(&row, native));
        assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Oversized, "{pointer}");
        assert!(schema.types.is_empty());
    }
    let schema = read(&replace(
        &row,
        &[("current_type_bytes", Val::Int(NATIVE_JSON_BYTES as i64 + 2)), ("current_type_schema", Val::Null)],
    ));
    assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Oversized);
}

#[test]
fn malformed_json_length_and_native_identity_do_not_become_available_schema() {
    let row = row();
    let context = crate::plan_cache::reads::cached_statements::context(&row).unwrap();
    let original = crate::plan_cache::reads::relational_inputs::parameters(&row, &context).unwrap();
    for changed in [
        replace(&row, &[("current_type_bytes", Val::Int(-1))]),
        replace(&row, &[("current_type_bytes", Val::Int(1))]),
        replace(&row, &[("current_type_observed_at", Val::Text("2026-11-19T12:00:00".into()))]),
        with_body(&row, json!({"module":{},"parameters":[],"types":[]})),
    ] {
        assert!(decode(&changed, &context, original.as_ref()).is_err());
    }
    let mut native = body(&row);
    native["types"][0]["indexes"][0]["columns"][0]["column_id"] = 2.into();
    assert!(decode(&with_body(&row, native), &context, original.as_ref()).is_err());
}

#[test]
fn every_required_native_array_stays_strict_when_missing_null_or_not_an_array() {
    let row = row();
    let context = crate::plan_cache::reads::cached_statements::context(&row).unwrap();
    let original = crate::plan_cache::reads::relational_inputs::parameters(&row, &context).unwrap();
    for pointer in ["/parameters", "/types", "/types/0/columns", "/types/0/indexes", "/types/0/indexes/0/columns"] {
        for replacement in [None, Some(Value::Null), Some(json!({}))] {
            let mut native = body(&row);
            let (parent, member) = pointer.rsplit_once('/').unwrap();
            let object = native.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            if let Some(value) = replacement {
                *object.get_mut(member).unwrap() = value;
            } else {
                object.remove(member).unwrap();
            }
            assert!(decode(&with_body(&row, native), &context, original.as_ref()).is_err(), "{pointer}");
        }
    }
}

#[test]
fn catalog_projection_bounds_every_nested_population_before_json_aggregation() {
    let sql = relation("native_text");
    for required in [
        "TOP(17)",
        "TOP(9)",
        "TOP(65)",
        "native_text.dbid=DB_ID()",
        "m.object_id=native_text.objectid",
        "tt.type_table_object_id",
        "p.is_readonly=1",
        "ORDER BY ic.index_column_id",
        "tt.is_memory_optimized",
        "SYSUTCDATETIME()",
    ] {
        assert!(sql.contains(required), "{required}");
    }
    for forbidden in ["COUNT(", "OPENJSON", "default_value", "definition", "dm_db_index_usage_stats", "GROUP BY"] {
        assert!(!sql.contains(forbidden), "{forbidden}");
    }
    assert_eq!(sql.matches("JSON_QUERY(ISNULL((").count(), 5, "every bounded array has one explicit empty result");
    assert_eq!(sql.matches(",N'[]'))").count(), 5);
    assert!(!sql.contains("COALESCE("), "a metadata subquery must not be evaluated twice");
    assert!(sql.contains("FOR JSON PATH,WITHOUT_ARRAY_WRAPPER)) AS module"), "missing module stays null");
    assert!(columns().contains(&format!("<={NATIVE_JSON_BYTES}")));
    let planned = crate::plan_cache::reads::cached_statements::detail_sql(true, true, 1);
    assert!(planned.contains(&relation("r")));
    assert!(!crate::plan_cache::reads::cached_statements::detail_sql(false, true, 1).contains("sys.table_types"));
    let cached = crate::plan_cache::reads::cached_definitions::listed::list_sql(
        &crate::plan_cache::reads::cached_definitions::Limits { sql: 4096, plan: 4096 },
    );
    assert!(cached.contains(&relation("qs")));
}
