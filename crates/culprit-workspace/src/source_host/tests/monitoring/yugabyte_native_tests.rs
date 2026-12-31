//! A real node of YugabyteDB, from the reads that the collector starts by itself to what a person reads.

use super::super::product_read::{list, only_incident, printed};
use super::native_support::{configured_workspace, default_period, watch::Watch};
use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{Environment, derived_diagnosis::DerivedParticipantRole as Role, error::SourceRefusal};
use culprit_portable_roster::engine_ids::YUGABYTE;
use culprit_protocol::connection::ConnectionSpec;
use culprit_yugabyte_knowledge::reads::recipes::approved;
use std::time::Duration;
use tokio_postgres::Client;

const CONNECTION: &str = "owned-builtin-yugabyte";
/// What the built-in approval covers, so it needs nobody's configuration.
const BASELINES: [&str; 4] =
    ["yugabyte.activity", "yugabyte.indexes", "yugabyte.statement-counters", "yugabyte.tables"];
const TABLE: &str = "public.stock_days";
const CLOSES_A_DAY: &str = "UPDATE public.stock_days SET closed=closed+1 WHERE id=1";

fn node() -> ConnectionSpec {
    let port = std::env::var("CULPRIT_YSQL_TEST_PORT").expect("the owned YugabyteDB fixture says its port");
    ConnectionSpec {
        engine: Some(YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(port.parse().unwrap()),
        database: Some("culprit_yugabyte".into()),
        user: Some("yugabyte".into()),
        environment: Environment::Local,
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    }
}

/// A session of an application of its own, with its process on the node.
async fn session(application: &str) -> (Client, i32) {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&YUGABYTE).unwrap();
    let connector = culprit_yugabyte_provider::native_test_connector(&node(), engine).unwrap();
    let client = connector.connect_unsettled_for_test(culprit_pgwire_host::INTERACTIVE).await.unwrap();
    // The connector opens every session read-only and with a short limit.
    let setup = format!(
        "SET default_transaction_read_only=off;SET statement_timeout='200s';SET application_name='{application}'"
    );
    client.batch_execute(&setup).await.unwrap();
    let process = client.query_one("SELECT pg_catalog.pg_backend_pid()", &[]).await.unwrap().get(0);
    (client, process)
}

fn configured(directory: &Path) -> (CollectorConfig, Workspace, Enrollment) {
    let (config, workspace) = configured_workspace(&node(), "CULPRIT_SMOKE_PASSWORD", directory, CONNECTION);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let mut enrolled: Vec<_> = plan.summary.automatic.iter().map(|source| source.recipe_id.as_str()).collect();
    enrolled.sort_unstable();
    assert_eq!(enrolled, BASELINES);
    for schedule in &plan.inventory.as_ref().unwrap().targets[0].schedules {
        assert_eq!(schedule.every_seconds, default_period(&schedule.id), "{}", schedule.id);
    }
    (config, workspace, plan)
}

/// This server's release, if nobody has approved yet what the collector reads there by itself.
async fn unapproved_release(client: &Client) -> Option<String> {
    let version: String = client.query_one("SHOW server_version", &[]).await.unwrap().get(0);
    let (_, build) = version.split_once("-YB-").unwrap();
    let is_approved =
        |source| approved(source).iter().any(|release| build.starts_with(&format!("{}.", release.series)));
    let approvals = BASELINES.map(is_approved);
    assert!(approvals.iter().all(|approval| *approval == approvals[0]), "{version}: {approvals:?}");
    let series: Vec<_> = build.split('.').take(2).collect();
    (!approvals[0]).then(|| format!("YugabyteDB {}", series.join(".")))
}

/// The transaction of the holder is open and does nothing. A poll asks the cluster itself who waits for whom, so there is
/// no question afterwards. The incident says who had the row and who waited, with their applications.
#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn normal_builtin_yugabyte_row_wait_names_who_had_the_row_and_who_waited_for_it() {
    let ((holder, held_by), (waiter, waited_in)) = (session("fixture-nightly").await, session("fixture-shop").await);
    holder.batch_execute(&format!("DROP TABLE IF EXISTS {TABLE}")).await.unwrap();
    holder
        .batch_execute(&format!("CREATE TABLE {TABLE}(id integer PRIMARY KEY,closed integer NOT NULL)"))
        .await
        .unwrap();
    holder.batch_execute(&format!("INSERT INTO {TABLE} VALUES(1,0)")).await.unwrap();
    holder.batch_execute("BEGIN READ WRITE").await.unwrap();
    holder.batch_execute(CLOSES_A_DAY).await.unwrap();
    let waits = tokio::spawn(async move {
        waiter.batch_execute("BEGIN READ WRITE").await?;
        waiter.batch_execute(CLOSES_A_DAY).await?;
        waiter.batch_execute("COMMIT").await
    });
    // Only the node says how long somebody has waited. Three times the limit leaves no doubt.
    tokio::time::sleep(Duration::from_millis(WaitLimit::WAIT.lasts_ms) * 3).await;

    let directory = tempfile::tempdir().unwrap();
    let cancellation = CancellationToken::new();
    let mut watch = Box::pin(Watch::start(directory.path(), configured(directory.path()), &cancellation)).await;
    let unapproved = unapproved_release(&holder).await;
    if unapproved.is_some() {
        BASELINES.map(|source| watch.may_not_read(source));
    }
    let ends = async { holder.batch_execute("ROLLBACK").await.unwrap() };
    let mut read = Box::pin(watch.read_everything(ends)).await;
    waits.await.unwrap().unwrap();
    holder.batch_execute(&format!("DROP TABLE {TABLE}")).await.unwrap();
    if let Some(release) = unapproved {
        eprintln!("the collector may not start its reads on {release}: {:?}", watch.refusals());
        assert_eq!(watch.refusals().len(), BASELINES.len());
        for why in watch.refusals() {
            assert!(matches!(why, SourceRefusal::UnapprovedRelease { found, .. } if *found == release), "{why:?}");
        }
        return;
    }
    assert_eq!(read[0], "yugabyte.activity");
    read.sort_unstable();
    assert_eq!(read, BASELINES, "the poll has the answer already, so nobody asks a second time");

    let pages = Box::pin(watch.told_about(CONNECTION)).await;
    let ((answer, case), printed) = (only_incident(&pages), printed(&pages));
    eprintln!("{}\n\n{printed}", list(&pages));
    let is_process = |id: Option<String>, process: i32| id.is_some_and(|id| id.ends_with(&format!("/{process}")));
    let head = case.only(Role::HeadBlocker);
    assert!(is_process(head.session_id(), held_by), "{held_by} had the row: {head:#?}");
    let affected = case.only(Role::Affected);
    assert!(is_process(affected.session_id(), waited_in), "{waited_in} waited: {affected:#?}");
    // YSQL counts waiting statements across the cluster. The local poll can name only the ones it sees.
    let waiting = case.case.impact.waiting.as_ref().unwrap();
    assert_eq!(waiting.requests, 1);
    assert!(waiting.at_least);
    assert!(WaitLimit::WAIT.is_long(waiting.longest_ms));
    assert!(head.sightings.iter().any(|seen| seen.waiters.is_some_and(|count| count.at_least == 1)));
    let headline = answer.headline.as_deref().unwrap();
    let who =
        format!("Session {} kept at least 1 request waiting. The longest had waited ", head.session_id().unwrap());
    assert!(headline.starts_with(&who), "{headline}");
    for said in [headline, "fixture-nightly", "fixture-shop", TABLE] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
}
