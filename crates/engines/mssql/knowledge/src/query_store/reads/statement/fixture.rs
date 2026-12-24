use crate::query_store::compilation::Compilation;
use crate::query_store::reads::definitions::Definition;
use crate::query_store::reads::payload::Payload;
use crate::query_store::reads::statement::CompilationStatement;
use culprit_model::workload::StatementOrigin;

pub fn from_definition(definition: &Definition) -> Option<CompilationStatement> {
    CompilationStatement::from_definition_in(definition, culprit_mssql_portable::PROFILE.grammar())
}

pub fn definition() -> Definition {
    let native = Compilation::decode(&crate::query_store::reads::fixture::compilation_row()).unwrap();
    Definition {
        id: native.identity.query_id.clone(),
        query: Some(native.identity),
        plan: None,
        origin: StatementOrigin::Application,
        variant_family: None,
        object_name: None,
        payload: Payload::Text("SELECT id FROM dbo.orders WHERE id=987654321 OPTION (RECOMPILE)".into()),
    }
}
