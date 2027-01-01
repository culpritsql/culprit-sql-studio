use super::*;

#[test]
fn table_types_that_a_login_may_not_see_name_the_right() {
    let summary = |schema: &MssqlCurrentTypeSchema| explain_schema(schema).unwrap().summary;
    let at = || "2026-11-19T12:00:00Z".to_owned();
    assert_eq!(
        summary(&MssqlCurrentTypeSchema::restricted(at(), "VIEW DEFINITION")),
        "Table-type metadata was unavailable with the collection permissions. \
         The login doesn't have the right VIEW DEFINITION, which this read needs."
    );
    // The server didn't say whether the login has it.
    assert_eq!(
        summary(&MssqlCurrentTypeSchema::unavailable(at(), MssqlCurrentTypeSchemaStatus::Restricted)),
        "Table-type metadata was unavailable with the collection permissions."
    );
}
