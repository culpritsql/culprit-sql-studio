use super::*;
use culprit_mssql_knowledge::query_store::reads::statement::fixture::{definition, from_definition};

#[test]
fn missing_optional_definition_and_conflicting_duplicates_never_choose_a_representative() {
    let statement = from_definition(&definition()).unwrap();
    let mut native =
        Compilation::decode(&culprit_mssql_knowledge::query_store::reads::fixture::compilation_row()).unwrap();
    assert!(bind_statement(&mut native, [Some(&statement), None]));
    assert!(!native.statement.is_available());
    let mut conflicting = statement.clone();
    conflicting.statement = DefinitionPayload::sql_with_grammar(
        "SELECT id FROM dbo.changed OPTION (RECOMPILE)",
        crate::DRIVER.owner().grammar(),
    );
    assert!(!bind_statement(&mut native, [Some(&statement), Some(&conflicting)]));
    assert_eq!(native.origin, StatementOrigin::Unknown);
}
