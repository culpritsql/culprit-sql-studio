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
    support::{Frame, Harness},
};
use crate::capture_fixtures::mysql_metadata_context::metadata_lock_original;
use culprit_core::telemetry::*;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_postgres_portable::capture::PostgresQuestion;

/// Incidents that ask this question next, one for each way to it. A new question doesn't compile before it has one here.
async fn incidents_that_ask(question: SourceReadQuestion) -> Vec<Runtime> {
    use SourceReadQuestion::{Mssql, Mysql, Postgres, ReadableSecondaryRecovery};
    vec![match question {
        ReadableSecondaryRecovery => readable_secondary_recovery::runtime(true).await,
        Postgres(PostgresQuestion::TransactionMetadata) => transaction_metadata::second_poll().await,
        Mysql(MysqlQuestion::MetadataLockContext) => Runtime::from_fixture(metadata_lock(question).await).await,
        Mssql(question) => match question {
            MssqlQuestion::CompilationHistory => {
                let failing_hour = Runtime::from_captured_fixture(query_history::fixture().await).await;
                return vec![answered_gateways().await, failing_hour];
            }
            MssqlQuestion::HyperscaleLogComponents => Runtime::from_fixture(log_rates::fixture(true).await).await,
            MssqlQuestion::TemporarySpaceContributors => {
                Runtime::from_fixture(temporary::fixture(true, true).await).await
            }
            MssqlQuestion::WorkerStarvation => Runtime::from_fixture(workers::fixture(false, true).await).await,
            MssqlQuestion::RelationalInputContext => relational_inputs::prepared(true).await,
            MssqlQuestion::CurrentExecutionProfile => execution_profiles::prepared(true).await,
            MssqlQuestion::OutputGrantRetention => Runtime::from_fixture(output_grants::fixture(true).await).await,
            MssqlQuestion::StatementDefinitions => statement_plans::answered_memory().await,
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
