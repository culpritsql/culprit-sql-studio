//! Which answer about the compilations of a query belongs to the run of it that failed.
use super::*;
use crate::{
    query_store::{
        fragment::QueryStoreFragment,
        reads::{
            compilation::CompilationLayout,
            fixture::{compilation_row, record, runtime_row},
        },
    },
    read_sources::query_store::QUERY_STORE,
    test_support::{
        database_followup::{DATABASE, receipts},
        page_waits::reference,
    },
};
use culprit_model::{plan::digest, runtime_measurement::NativeDefinitionReference};
use culprit_protocol::{CollectionTarget, QueryIdGeneration, TelemetryStream};

/// Query 3 failed with plan 4 in the database that was asked, and the answer comes from this one.
fn answered_by(database: &str) -> Result<QueryCompilationAnswer> {
    let compiled = CompilationLayout::Heaviest.decode(&compilation_row(), &QueryIdGeneration::InTarget).unwrap();
    let plan = NativeIdentity::new("4").qualified("initial_compile_at", "2020-01-01T06:00:00.1533333Z");
    let defined = |native| Some(NativeDefinitionReference { native, definition_id: Some(digest(b"definition")) });
    let references = StatementReferences { query: defined(compiled.identity.native()), plan: defined(plan) };
    let failed = record(&runtime_row(1000), TelemetryStream::QueryRuntime, references).unwrap();
    let QueryStoreFragment::QueryRuntime(failed) = failed else { panic!("a run") };

    let mut read = receipts(QUERY_COMPILATION.id, SourceState::Collected);
    read.basis = reference(NativeRecordIdentity::Runtime(failed.key.native.clone()), 0);
    let CollectionTarget::Database(answering) = &mut read.result_context.target else { panic!("a database") };
    answering.incarnation = Some(database.into());
    let hour = TelemetryInterval {
        native_id: "8".into(),
        from: "2020-01-01T06:00:00Z".into(),
        until: "2020-01-01T07:00:00Z".into(),
    };
    QueryCompilationAnswer::from_runtime(read, QUERY_STORE.id, &hour, &failed, QueryCompilationSelection::NotObserved)
}

/// A copy of a database has its Query Store too, with the same numbers. What is compiled there says nothing about this run.
#[test]
fn the_compilations_of_another_database_are_no_answer_about_a_failed_run() {
    assert!(answered_by(DATABASE).is_ok());
    assert!(answered_by("a copy").is_err());
}
