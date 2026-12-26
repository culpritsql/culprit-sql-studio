//! Every question that this release declares, as its incident comes to ask it.
use super::{
    current_request_work::{
        mssql::{execution_profiles, relational_inputs},
        readable_secondary_recovery,
    },
    runtime::Runtime,
    source_reads::{
        answered_gateways, log_rates, output_grants, query_history, statement_plans, temporary, transaction_metadata,
        workers,
    },
    support::{Frame, Harness, boxed},
};
use crate::capture_fixtures::mysql_metadata_context::metadata_lock_original;
use culprit_core::telemetry::*;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_postgres_portable::capture::PostgresQuestion;

/// Incidents that ask this question next, one for each way to it. A new question doesn't compile before it has one here.
async fn incidents_that_ask(question: SourceReadQuestion) -> Vec<Runtime> {
    use SourceReadQuestion::{Mssql, Mysql, Postgres, ReadableSecondaryRecovery};
    let from = Runtime::from_fixture;
    vec![match question {
        ReadableSecondaryRecovery => boxed(|| readable_secondary_recovery::runtime(true)).await,
        Postgres(PostgresQuestion::TransactionMetadata) => boxed(transaction_metadata::second_poll).await,
        Mysql(MysqlQuestion::MetadataLockContext) => {
            boxed(move || async move { from(metadata_lock(question).await).await }).await
        }
        Mssql(question) => match question {
            MssqlQuestion::CompilationHistory => {
                let failing_hour =
                    boxed(|| async { Runtime::from_captured_fixture(query_history::fixture().await).await }).await;
                return vec![boxed(answered_gateways).await, failing_hour];
            }
            MssqlQuestion::HyperscaleLogComponents => {
                boxed(|| async { from(log_rates::fixture(true).await).await }).await
            }
            MssqlQuestion::TemporarySpaceContributors => {
                boxed(|| async { from(temporary::fixture(true, true).await).await }).await
            }
            MssqlQuestion::WorkerStarvation => {
                boxed(|| async { from(workers::fixture(false, true).await).await }).await
            }
            MssqlQuestion::RelationalInputContext => boxed(|| relational_inputs::prepared(true)).await,
            MssqlQuestion::CurrentExecutionProfile => boxed(|| execution_profiles::prepared(true)).await,
            MssqlQuestion::OutputGrantRetention => {
                boxed(|| async { from(output_grants::fixture(true).await).await }).await
            }
            MssqlQuestion::StatementDefinitions => {
                let keeps_tempdb = boxed(|| async { from(statement_plans::keeping_tempdb().await).await }).await;
                return vec![boxed(statement_plans::answered_memory).await, keeps_tempdb];
            }
        },
    }]
}

/// A request of MySQL that waits for a metadata lock.
async fn metadata_lock(question: SourceReadQuestion) -> Harness {
    let original = metadata_lock_original();
    let mut fixture =
        Harness::with_activity(Frame { source: original.source, records: vec![original.original.record] }).await;
    let recipe = &mut fixture.backend.recipe;
    recipe.id = "fixture.metadata-lock-context".into();
    recipe.selector = question.selector();
    let RecipeAdmission::Measured(receipt) = &mut recipe.admission else { panic!("a measured recipe") };
    receipt.recipe_id = recipe.id.clone();
    receipt.selector = recipe.selector.clone();
    let context = fixture.backend.activity.source.activity_read_context().unwrap();
    receipt.scope = RecipeCostScope::NativeRead(SourceReadExecutionScope::from_context(question, &context).unwrap());
    fixture
}

/// The collector looks for the row that a question starts from in the capture that has just arrived, and asks nobody if the
/// row isn't there. So a question that names another row, or none, would be declared, measured and never asked.
#[tokio::test]
async fn every_question_is_asked_and_starts_from_a_row_that_the_collector_has() {
    for question in SourceReadQuestion::all() {
        for mut runtime in incidents_that_ask(question).await {
            assert!(runtime.enroll().await, "nobody asks {question:?}");
            let intents = runtime.fixture.journal.focused_intents().await.unwrap();
            let asked = intents.into_iter().find_map(|intent| match intent.focus {
                DiagnosticFocus::SourceRead { focus } if focus.question == question => Some(focus),
                _ => None,
            });
            let focus = asked.unwrap_or_else(|| panic!("the incident asks something else before {question:?}"));
            for row in std::iter::once(focus.basis.as_ref()).chain(focus.prerequisite.observation()) {
                let found = runtime.fixture.outbox.diagnostic_evidence(row).await;
                assert!(found.is_ok(), "{question:?} starts from a row that is nowhere: {:?}", found.err());
            }
        }
    }
}
