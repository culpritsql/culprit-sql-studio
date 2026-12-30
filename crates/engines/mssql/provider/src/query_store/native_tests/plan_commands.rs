//! The commands that a finding about a plan or a hint gives, sent as they're written to a server of every release. They change
//! the plans of a user's database, so a parameter that the server doesn't know must not get into them.
use super::*;
use crate::{
    conn::MsClient,
    query_store::tuning::{Kind, Layout, read_kind},
};
use culprit_model::{AdviceDisclosure::Granted, AdviceSql};
use culprit_mssql_knowledge::{
    query_store::replicas::PRIMARY,
    workload_advice::{PlanCommand, QueryStorePolicy, QueryStoreScope, capture::TuningRow, clears_hints_of_a_group},
};
use culprit_mssql_portable::{PROFILE, query_store_advice::Command};

const STATEMENT: &str = "SELECT N'plan-command-fixture' AS label, SUM(v.n) AS n FROM (VALUES(1),(2),(3)) v(n)";
const VERSION: &str = "SELECT CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')) AS found";
const REPLICAS: &str = "SELECT ISNULL(STRING_AGG(CONCAT(replica_group_id,' with role ',role_type,' and name ',replica_name),', '),'') AS found FROM sys.query_store_replicas";
const HAS_REPLICAS: &str =
    "SELECT CASE WHEN OBJECT_ID(N'sys.query_store_replicas') IS NULL THEN '0' ELSE '1' END AS found";
const GROUPS: &str = "SELECT ISNULL(STRING_AGG(replica_group_id,', '),'') AS found FROM (SELECT DISTINCT replica_group_id FROM sys.query_store_runtime_stats) r";
const HINTS: &str = "SELECT CONVERT(varchar(9),COUNT(*)) AS found FROM sys.query_store_query_hints";
const LOCATIONS: &str = "SELECT ISNULL(STRING_AGG(CONCAT('plan ',plan_id,' in group ',replica_group_id),', '),'') AS found FROM sys.query_store_plan_forcing_locations";

async fn text(client: &mut MsClient, sql: &str) -> String {
    crate::conn::query_one(client, sql).await.unwrap().string("found")
}

/// Runs the command alone, and says what the server has against it.
async fn run(client: &mut MsClient, command: &AdviceSql) -> (String, Option<String>) {
    let sql = command.render(Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap();
    let answer = match client.simple_query(sql.as_str()).await {
        Ok(answer) => answer.into_results().await.map(|_| ()),
        Err(error) => Err(error),
    };
    (sql, answer.err().map(|error| error.to_string()))
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn every_command_about_a_plan_or_a_hint_does_what_it_says_as_it_is_written() {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap().parse::<u16>().unwrap();
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let database = format!("culprit_plan_commands_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
    let mut admin =
        crate::test_support::connect(&config(port, "master", &password, "culprit"), SessionKind::User).await.unwrap();
    batch(&mut admin, &format!("CREATE DATABASE [{database}]")).await;
    batch(
        &mut admin,
        &format!("ALTER DATABASE [{database}] SET QUERY_STORE=ON (OPERATION_MODE=READ_WRITE,QUERY_CAPTURE_MODE=ALL)"),
    )
    .await;
    let mut client =
        crate::test_support::connect(&config(port, &database, &password, "plan-commands"), SessionKind::User)
            .await
            .unwrap();
    crate::test_support::query_store_ready(&mut client).await;
    // For the log of the job, before anything here can fail.
    let lists_replicas = text(&mut client, HAS_REPLICAS).await == "1";
    if lists_replicas {
        println!("replicas: [{}]", text(&mut client, REPLICAS).await);
    }
    batch(&mut client, STATEMENT).await;
    batch(&mut client, "EXEC sys.sp_query_store_flush_db").await;
    let found = text(&mut client, &format!(
        "SELECT CONCAT(MAX(p.query_id),' ',MAX(p.plan_id)) AS found FROM sys.query_store_plan p JOIN sys.query_store_query q ON q.query_id=p.query_id JOIN sys.query_store_query_text t ON t.query_text_id=q.query_text_id WHERE t.query_sql_text=N'{}'",
        STATEMENT.replace('\'', "''")
    ))
    .await;
    let (query, plan) = found.split_once(' ').expect("the statement of this test");

    let pool = Arc::new(Pool::new(config(port, &database, &password, "culprit"), None));
    let mut read = crate::read::ReadSession::new(pool.clone(), CollectionBudget::default());
    let layout = Layout::read(&mut read).await.unwrap();
    let scope = layout.plan_scope();
    let has_groups = scope != QueryStoreScope::Local;
    assert_eq!(has_groups, lists_replicas);
    if has_groups {
        println!("groups of the rows: [{}]", text(&mut client, GROUPS).await);
        assert_eq!(scope, QueryStoreScope::ReplicaGroup { id: PRIMARY.into() }, "this server has no secondary");
    }
    // The workload of a scan has the same group, or the findings would lose their cost and their commands.
    let mut workload = crate::query_store::reader::open(pool);
    workload.summary(60).await.unwrap();
    let group = workload.selected_population().unwrap();
    assert!(scope.qualifies(workload.population_catalog().unwrap(), group.as_ref()), "{scope:?} and {group:?}");
    assert_eq!(workload.close().await, SourceShutdown::Quiescent);

    let mut wrong = Vec::new();
    let force = |action| scope.force_command(action, query, plan).unwrap();
    let mut commands = vec![(force(PlanCommand::Force), "1"), (force(PlanCommand::Unforce), "0")];
    if has_groups {
        // A server that has the plans of a secondary too gets the number of a group. The parameter has the same name there.
        commands.push((Command::Force(plan).advice(query, Some(PRIMARY)).unwrap(), "1"));
        commands.push((Command::Unforce(plan).advice(query, Some(PRIMARY)).unwrap(), "0"));
    }
    let is_forced =
        format!("SELECT CONVERT(varchar(1),is_forced_plan) AS found FROM sys.query_store_plan WHERE plan_id={plan}");
    for (command, expected) in &commands {
        let (sql, error) = run(&mut client, command).await;
        let forced = text(&mut client, &is_forced).await;
        println!("{sql} -> forced: {forced}{}", error.as_ref().map(|error| format!(", {error}")).unwrap_or_default());
        if has_groups {
            println!("forcing locations: [{}]", text(&mut client, LOCATIONS).await);
        }
        if error.is_some() || forced != *expected {
            wrong.push(sql);
        } else if forced == "1" {
            let rows = read_kind(&mut read, Kind::ForcedPlans, &layout, 8).await.unwrap().unwrap().rows;
            let [TuningRow::ForcedPlan(row)] = rows.as_slice() else { panic!("one forced plan: {rows:?}") };
            assert_eq!((row.query_id.as_str(), row.plan_id.as_str(), &row.plan_scope), (query, plan, &scope));
        }
    }
    if has_groups {
        let mut probe = crate::probe::tests::probe(3, false);
        probe.version = text(&mut client, VERSION).await;
        let server = crate::probe::server_info(&probe, vec![], vec![], crate::conn::standalone_owner());
        let takes_a_group = clears_hints_of_a_group(&server);
        for group in [None, Some(PRIMARY)] {
            let hint = format!("EXEC sys.sp_query_store_set_hints @query_id={query}, @query_hints=N'OPTION(MAXDOP 1)'");
            batch(&mut client, &hint).await;
            let (sql, error) = run(&mut client, &Command::ClearHints.advice(query, group).unwrap()).await;
            let left = text(&mut client, HINTS).await;
            println!("{sql} -> hints left: {left}{}", error.map(|error| format!(", {error}")).unwrap_or_default());
            // Where the server refuses the group, nobody gets this command.
            if (left == "0") != (group.is_none() || takes_a_group) {
                wrong.push(format!(
                    "{sql} leaves {left} hints, and the advice for {} expects another number",
                    server.version
                ));
            }
        }
        batch(&mut client, &format!("EXEC sys.sp_query_store_clear_hints @query_id={query}")).await;
        // For the log of the job: what the server says to a group whose replica doesn't exist.
        for command in ["sys.sp_query_store_force_plan", "sys.sp_query_store_unforce_plan"] {
            let sql = format!("EXEC {command} @query_id={query}, @plan_id={plan}, @replica_group_id=2");
            let error = match client.simple_query(sql.as_str()).await {
                Ok(answer) => answer.into_results().await.err(),
                Err(error) => Some(error),
            };
            let locations = text(&mut client, LOCATIONS).await;
            let forced = text(&mut client, &is_forced).await;
            println!("{sql} -> forced: {forced}, locations: [{locations}], error: {error:?}");
        }
    }
    assert_eq!(read.close().await, SourceShutdown::Quiescent);
    assert!(wrong.is_empty(), "this server doesn't do what these say:\n{}", wrong.join("\n"));
}
