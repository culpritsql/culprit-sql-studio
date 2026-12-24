use super::fixture::{body, read, row, with_body};
use super::*;
use crate::plan_cache::definitions::MssqlCurrentTypeSchemaExt;
use crate::row::{Val, replace};
use culprit_mssql_portable::plan::MssqlCurrentTypeSchemaStatus;
use serde_json::json;

#[test]
fn native_heap_type_requires_an_explicit_empty_index_array_without_loosening_the_decoder() {
    let row = row();
    let context = crate::plan_cache::reads::cached_statements::context(&row).unwrap();
    let original = crate::plan_cache::reads::relational_inputs::parameters(&row, &context).unwrap();
    // SQL Server 16.0.4325.4 returned this heap shape with the indexes member omitted. Native identity/time
    // remains supplied by the shared fixture; the column facts and absence match the owned native payload.
    let mut native = body(&row);
    native["types"][0]["memory_optimized"] = false.into();
    native["types"][0]["columns"] = json!([{
        "column_id":1,"name":"id","user_type_id":56,"system_type_id":56,
        "type_schema":"sys","type_name":"int","max_length":4,"precision":10,"scale":0,
        "nullable":false,"identity":false,"computed":false,"collation":null
    }]);
    native["types"][0].as_object_mut().unwrap().remove("indexes").unwrap();
    assert!(decode(&with_body(&row, native.clone()), &context, original.as_ref()).is_err());
    native["types"][0]["indexes"] = json!([]);
    let corrected = with_body(&row, native);
    let schema = read(&corrected);
    assert_eq!(schema.status, MssqlCurrentTypeSchemaStatus::Available);
    assert!(schema.is_valid_for(&context, original.as_ref()));
    assert!(!schema.types[0].memory_optimized);
    assert!(schema.types[0].indexes.is_empty());
    assert_eq!(schema.types[0].columns[0].name, "id");
    assert_eq!(schema.types[0].columns[0].max_length, 4);
    assert_eq!(schema.types[0].columns[0].precision, 10);
    assert_eq!(schema.types[0].columns[0].collation, None);
    let cached = crate::plan_cache::reads::cached_definitions::fixture::decode(
        &corrected,
        &crate::plan_cache::reads::cached_definitions::Limits { sql: 128 * 1024, plan: 128 * 1024 },
        None,
    )
    .unwrap();
    let retained = crate::plan_cache::reads::actual::retained::decode(&corrected, 128 * 1024, 128 * 1024).unwrap();
    assert_eq!(cached.current_type_schema.as_ref(), Some(&schema));
    assert_eq!(retained.current_type_schema.as_ref(), Some(&schema));
}

#[test]
fn current_catalog_context_reuses_shared_cached_and_retained_decoders_without_queries() {
    let row = row();
    let cached = crate::plan_cache::reads::cached_definitions::fixture::decode(
        &row,
        &crate::plan_cache::reads::cached_definitions::Limits { sql: 128 * 1024, plan: 128 * 1024 },
        None,
    )
    .unwrap();
    let retained = crate::plan_cache::reads::actual::retained::decode(&row, 128 * 1024, 128 * 1024).unwrap();
    assert_eq!(cached.current_type_schema, retained.current_type_schema);
    assert_eq!(cached.current_type_schema.as_ref().unwrap().status, MssqlCurrentTypeSchemaStatus::Available);
    assert!(cached.statement.payload.is_available());
    assert!(retained.payload.text().is_some());
    let restricted = replace(&row, &[("current_type_visibility", Val::Int(0))]);
    let retained = crate::plan_cache::reads::actual::retained::decode(&restricted, 128 * 1024, 128 * 1024).unwrap();
    assert!(retained.module_parameters.is_some());
    assert!(retained.payload.text().is_some());
    assert_eq!(retained.current_type_schema.unwrap().status, MssqlCurrentTypeSchemaStatus::Restricted);
}
