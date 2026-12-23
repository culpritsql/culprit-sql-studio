use crate::plan_cache::reads::relational_inputs::type_schema::decode;
use crate::row::{NativeRow, Val, optional_text, replace};
use culprit_mssql_portable::plan::MssqlCurrentTypeSchema;
use serde_json::{Value, json};

pub fn with_schema(row: &NativeRow) -> NativeRow {
    let context = crate::plan_cache::reads::cached_statements::context(row).unwrap();
    let original = crate::plan_cache::reads::relational_inputs::parameters(row, &context).unwrap().unwrap();
    let (parameter, data_type) = original.table_parameters.first_key_value().unwrap();
    let body = json!({
        "module": {
            "identity":{"database_id": context.database_id,"object_id":original.object_id,
                "created_without_offset":"2026-11-14T12:00:00.003"},
            "schema":"dbo","name":"consume","modified_without_offset":"2026-11-19T11:00:00.007"
        },
        "parameters":[{"parameter_id":1,"name":parameter,"user_type_id":257}],
        "types":[{
            "schema_id":1,"user_type_id":257,"schema":data_type[0],"name":data_type[1],
            "backing_object":{"database_id":context.database_id,"object_id":2001,
                "created_without_offset":"2026-11-19T11:00:00.003"},
            "modified_without_offset":"2026-11-19T11:00:00.007","memory_optimized":true,
            "columns":[{"column_id":1,"name":"München","user_type_id":231,"system_type_id":231,
                "type_schema":"sys","type_name":"nvarchar","max_length":128,"precision":0,"scale":0,
                "nullable":false,"identity":false,"computed":false,"collation":"Latin1_General_100_BIN2"}],
            "indexes":[{"index_id":2,"name":"ix_rows","type_code":7,"native_type":"NONCLUSTERED HASH",
                "unique":false,"primary_key":false,"unique_constraint":false,"disabled":false,
                "hypothetical":false,"columns":[{"index_column_id":1,"column_id":1,"name":"München",
                    "key_ordinal":0,"descending":false,"included":false}]}]
        }]
    });
    replace(
        &with_body(row, body),
        &[
            ("current_type_observed_at", Val::Text("2026-11-19T12:00:00.1234567Z".into())),
            ("current_type_visibility", Val::Int(1)),
        ],
    )
}

pub fn row() -> NativeRow {
    with_schema(&crate::plan_cache::reads::retained_definitions::fixture::tvp_row())
}

pub fn with_body(row: &NativeRow, value: Value) -> NativeRow {
    let body = serde_json::to_string(&value).unwrap();
    replace(
        row,
        &[
            ("current_type_bytes", Val::Int((body.encode_utf16().count() * 2) as i64)),
            ("current_type_schema", Val::Text(body)),
        ],
    )
}

pub fn body(row: &NativeRow) -> Value {
    serde_json::from_str(&optional_text(row, "current_type_schema").unwrap().unwrap()).unwrap()
}

pub fn read(row: &NativeRow) -> MssqlCurrentTypeSchema {
    let context = crate::plan_cache::reads::cached_statements::context(row).unwrap();
    let original = crate::plan_cache::reads::relational_inputs::parameters(row, &context).unwrap();
    decode(row, &context, original.as_ref()).unwrap().unwrap()
}
