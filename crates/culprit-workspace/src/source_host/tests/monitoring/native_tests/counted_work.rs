//! What costs most on a server, although no poll ever saw it run. Only the server's own counters know it.

use super::super::super::product_read::{answers, list, opened_finding, printed, sql};
use super::super::native_support::watch::Watch;
use super::*;
use culprit_model::derived_diagnosis::DerivedAttributionStatus;
use culprit_postgres_provider::native_test_support::CountedWorkFixture;
use culprit_protocol::derived_diagnosis::DerivedAnswerKind;

/// The counters are read before the work and a minute after it. The finding has the statement with the server's own number
/// for it and its share of everything that ran in between.
#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory"]
async fn normal_builtin_pg_counters_name_the_statement_that_did_most_of_the_work_and_that_no_poll_saw() {
    CountedWorkFixture::run(|fixture| {
        Box::pin(async move {
            let directory = owned::automatic_directory("counted-work").unwrap();
            let cancellation = fixture.cancellation.clone();
            let configured = configured_spec(&owned::connection_spec(), "CULPRIT_PREVIEW_PG_PASSWORD", &directory);
            let mut watch = Box::pin(Watch::start(&directory, configured, &cancellation)).await;
            watch.every_minute("postgres.statement-counters");
            Box::pin(watch.read_everything(async {})).await;
            Box::pin(fixture.work()).await;
            let mut again = Box::pin(watch.read(2)).await;
            again.sort_unstable();
            assert_eq!(again, ["postgres.activity", "postgres.statement-counters"]);
            let pages = Box::pin(watch.told_about(NATIVE_CONNECTION)).await;
            let printed = printed(&pages);
            eprintln!("{}\n\n{printed}", list(&pages));

            let first = answers(&pages)[0];
            assert_eq!(first.kind, DerivedAnswerKind::Finding, "{printed}");
            assert!(sql(first).unwrap().contains("folders one JOIN "), "{first:#?}");
            let finding = opened_finding(&pages, first);
            let statement = finding.statement.as_ref().unwrap();
            let queries = statement.queries.iter().map(|query| query.query_id.clone());
            assert_eq!(queries.collect::<Vec<_>>(), [fixture.statement_id().await]);
            assert_eq!(finding.case.status, DerivedAttributionStatus::CandidatesOnly);
            let [share] = finding.case.impact.shares.as_slice() else { panic!("{:?}", finding.case.impact) };
            assert!(share.ratio() > 0.5 && share.own > 0.0, "{share:?}");
        })
    })
    .await;
}
