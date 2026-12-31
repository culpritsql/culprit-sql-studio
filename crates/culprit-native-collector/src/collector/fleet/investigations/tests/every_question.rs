//! Every question that this release declares, as its incident comes to ask it.
use super::{
    current_request_work::{
        mssql::{ended, execution_profiles, relational_inputs},
        readable_secondary_recovery,
    },
    runtime::Runtime,
    source_reads::{
        answered_gateways, group_conflicts, group_members, log_rates, node_work, output_grants, query_history,
        statement_plans, stopped_replicas, subscription_writers, temporary, that_answers, transaction_metadata,
        workers,
    },
    support::{Frame, Harness, boxed},
};
use crate::capture_fixtures::mysql_metadata_context::metadata_lock_original;
use culprit_core::telemetry::*;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_yugabyte_knowledge::source_question::YugabyteQuestion;
use futures_util::future::LocalBoxFuture;

/// Each route to this question builds a fresh incident. Poll one at a time so the diagnostic pipeline
/// runs after this match has returned and the previous runtime has been dropped.
pub(super) fn incidents_that_ask(question: SourceReadQuestion) -> Vec<LocalBoxFuture<'static, Runtime>> {
    use SourceReadQuestion::{Mssql, Mysql, Postgres, ReadableSecondaryRecovery, Yugabyte};
    let from = Runtime::from_fixture;
    let incident: LocalBoxFuture<'static, Runtime> = match question {
        ReadableSecondaryRecovery => boxed(|| readable_secondary_recovery::runtime(true)),
        Postgres(PostgresQuestion::TransactionMetadata) => boxed(transaction_metadata::second_poll),
        Postgres(PostgresQuestion::SubscriptionWriters) => {
            boxed(|| async move { from(subscription_writers::fixture().await).await })
        }
        Mysql(MysqlQuestion::MetadataLockContext) => boxed(|| async move { from(metadata_lock(question).await).await }),
        Mysql(MysqlQuestion::GroupMemberLog) => boxed(|| async move { from(group_members::fixture().await).await }),
        Yugabyte(YugabyteQuestion::NodeWork) => boxed(|| async move { from(node_work::fixture().await).await }),
        Mysql(MysqlQuestion::ConflictLosers) => boxed(|| async move { from(group_conflicts::fixture().await).await }),
        Mysql(MysqlQuestion::ReplicaWriters) => boxed(|| async move { from(stopped_replicas::fixture().await).await }),
        Mssql(question) => match question {
            MssqlQuestion::CompilationHistory => {
                return vec![
                    boxed(answered_gateways),
                    boxed(|| async { Runtime::from_captured_fixture(query_history::fixture().await).await }),
                ];
            }
            MssqlQuestion::HyperscaleLogComponents => {
                boxed(|| async move { from(log_rates::fixture(true).await).await })
            }
            MssqlQuestion::TemporarySpaceContributors => {
                boxed(|| async move { from(temporary::fixture(true, true).await).await })
            }
            MssqlQuestion::WorkerStarvation => boxed(|| async move { from(workers::fixture(false, true).await).await }),
            MssqlQuestion::RelationalInputContext => boxed(|| relational_inputs::prepared(true)),
            MssqlQuestion::CurrentExecutionProfile => boxed(|| execution_profiles::prepared(true)),
            MssqlQuestion::OutputGrantRetention => {
                boxed(|| async move { from(output_grants::fixture(true).await).await })
            }
            MssqlQuestion::StatementDefinitions => {
                return vec![
                    boxed(statement_plans::answered_memory),
                    boxed(|| async move { from(statement_plans::keeping_tempdb().await).await }),
                    boxed(|| ended::gone(Some("CCDD"))),
                ];
            }
        },
    };
    vec![incident]
}

/// A request of MySQL that waits for a metadata lock.
async fn metadata_lock(question: SourceReadQuestion) -> Harness {
    let original = metadata_lock_original();
    let fixture =
        Harness::with_activity(Frame { source: original.source, records: vec![original.original.record] }).await;
    that_answers(fixture, question, "fixture.metadata-lock-context")
}

/// The collector looks for the row that a question starts from in the capture that has just arrived, and asks nobody if the
/// row isn't there. So a question that names another row, or none, would be declared, measured and never asked.
#[tokio::test]
async fn every_question_is_asked_and_starts_from_a_row_that_the_collector_has() {
    for question in SourceReadQuestion::all() {
        for incident in incidents_that_ask(question) {
            let mut runtime = incident.await;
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
