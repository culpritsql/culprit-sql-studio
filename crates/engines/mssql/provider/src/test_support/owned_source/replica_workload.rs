//! Retain the selected replica actors and the independent native compiling-database witness.
use crate::{
    MssqlProvider,
    conn::{MsClient, SessionKind},
    read::{integer, text},
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_model::{NativeActivityIdentity, Result};
use culprit_mssql_knowledge::plan_cache::runtime::CachedStatementContext;
use futures_util::FutureExt;
use std::{
    future::Future,
    panic::{AssertUnwindSafe, resume_unwind},
    time::Duration,
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ReplicaWorkload {
    pub provider: MssqlProvider,
    pub role: String,
    pub actor: NativeActivityIdentity,
    pub expected: Vec<CachedStatementContext>,
    pub foreign: CachedStatementContext,
}

fn sql(database: &str, secondary_only: bool) -> String {
    let database = culprit_mssql_portable::PROFILE.dialect().quote(database).unwrap();
    if secondary_only {
        format!("SELECT MAX(DATALENGTH(owner)) AS readable_secondary_only FROM {database}.dbo.culprit_ag_marker")
    } else {
        format!("SELECT COUNT_BIG(*) AS readable_member_common FROM {database}.dbo.culprit_ag_marker")
    }
}

async fn scalar(client: &mut MsClient, sql: &str) -> i64 {
    let rows = tokio::time::timeout(COMMAND_TIMEOUT, async {
        client.simple_query(sql).await.unwrap().into_results().await.unwrap()
    })
    .await
    .expect("owned SELECT must finish within its fixture deadline");
    let [rows] = rows.as_slice() else { panic!("one owned result set") };
    let [row] = rows.as_slice() else { panic!("one owned scalar") };
    assert_eq!(row.columns().len(), 1);
    let row = crate::value::from_tds(row);
    let (column, _) = row.columns().next().unwrap();
    integer(&row, column).expect("native integral scalar")
}

async fn session(client: &mut MsClient) -> NativeActivityIdentity {
    let row = tokio::time::timeout(COMMAND_TIMEOUT, crate::conn::query_one(client,
        "SELECT /* culprit fixture */ CONVERT(bigint,@@SPID) AS id,CONVERT(varchar(40),CAST(login_time AS datetime2),126) AS generation FROM sys.dm_exec_sessions WHERE session_id=@@SPID"
    )).await.unwrap().unwrap();
    NativeActivityIdentity {
        id: integer(&row, "id").unwrap().to_string(),
        generation: crate::sql_time::native_time(&text(&row, "generation").unwrap()).unwrap(),
    }
}

async fn database_id(client: &mut MsClient) -> u32 {
    let row = tokio::time::timeout(
        COMMAND_TIMEOUT,
        crate::conn::query_one(client, "SELECT /* culprit fixture */ CONVERT(bigint,DB_ID()) AS id"),
    )
    .await
    .unwrap()
    .unwrap();
    u32::try_from(integer(&row, "id").unwrap()).unwrap()
}

async fn cache_contexts(client: &mut MsClient, sql: &str) -> Vec<CachedStatementContext> {
    let query_sql = format!(
        "SELECT TOP(4) /* culprit fixture */ {context} {relation} WHERE pa.attribute='dbid' AND st.text=@P1 OPTION(MAXDOP 1)",
        context = crate::cached_statements::context_columns(),
        relation = crate::cached_statements::relation(),
    );
    let rows = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut query = tiberius::Query::new(query_sql);
        query.bind(sql);
        query.query(client).await.unwrap().into_results().await.unwrap()
    })
    .await
    .expect("bounded independent native cache oracle");
    let [rows] = rows.as_slice() else { panic!("one bounded native cache relation") };
    assert!(rows.len() <= 3, "the fourth row witnesses unexpected cache ambiguity");
    rows.iter().map(|row| crate::cached_statements::context(&crate::value::from_tds(row)).unwrap()).collect()
}

pub async fn with_replica_workload<F: Future<Output = Result<()>>>(
    verify: impl FnOnce(ReplicaWorkload) -> F,
) -> Result<()> {
    let role = std::env::var("CULPRIT_MSSQL_REPLICATION_EXPECT_ROLE").expect("explicit owned AG role");
    assert!(matches!(role.as_str(), "primary" | "secondary"));
    let secondary = role == "secondary";
    let fixture = tokio::time::timeout(COMMAND_TIMEOUT, OwnedSourceFixture::open("culprit-readable-workload-source"))
        .await
        .unwrap()
        .unwrap();
    let mut actor =
        connect(&fixture.connection_config(&fixture.database, "culprit-owned-readable-workload"), SessionKind::User)
            .await
            .unwrap();
    let mut master =
        connect(&fixture.connection_config("master", "culprit-owned-foreign-cache"), SessionKind::User).await.unwrap();
    let result = AssertUnwindSafe(async {
        let selected_database_id = database_id(&mut actor).await;
        assert!(selected_database_id > 4);
        assert_eq!(database_id(&mut master).await, 1);
        let actor_id = session(&mut actor).await;
        let common = sql(&fixture.database, false);
        let secondary_sql = sql(&fixture.database, true);
        tokio::time::timeout(COMMAND_TIMEOUT, batch(&mut master, "DBCC FREEPROCCACHE WITH NO_INFOMSGS")).await.unwrap();
        tokio::time::timeout(COMMAND_TIMEOUT, batch(&mut actor, "BEGIN TRANSACTION")).await.unwrap();
        assert_eq!(scalar(&mut actor, &common).await, 1);
        if secondary {
            assert_eq!(scalar(&mut actor, &secondary_sql).await, 24);
        }
        assert_eq!(scalar(&mut master, &common).await, 1, "same SQL is also cached under a foreign compiling database");
        let oracle = cache_contexts(&mut master, &common).await;
        let originals = oracle.iter().filter(|row| row.database_id == selected_database_id).collect::<Vec<_>>();
        let [original] = originals.as_slice() else { panic!("one local native compile context") };
        let original = (**original).clone();
        let foreigners = oracle.iter().filter(|row| row.database_id == 1).collect::<Vec<_>>();
        let [foreign] = foreigners.as_slice() else { panic!("one independent master native compile context") };
        let foreign = (**foreign).clone();
        assert_ne!(original.identity, foreign.identity);
        let mut expected = vec![original];
        if secondary {
            let rows = cache_contexts(&mut actor, &secondary_sql).await;
            let [only] = rows.as_slice() else { panic!("one secondary-only native statement") };
            assert_eq!(only.database_id, selected_database_id);
            expected.push(only.clone());
        }
        verify(ReplicaWorkload { provider: fixture.provider(), role, actor: actor_id, expected, foreign }).await
    })
    .catch_unwind()
    .await;
    let rollback = if result.is_ok() {
        Some(
            tokio::time::timeout(COMMAND_TIMEOUT, async {
                actor.simple_query("IF @@TRANCOUNT>0 ROLLBACK TRANSACTION").await?.into_results().await
            })
            .await,
        )
    } else {
        // A failed or timed-out response may still own the socket. Retire it instead of issuing follow-up SQL.
        None
    };
    drop(actor);
    drop(master);
    let result = match result {
        Ok(result) => result,
        Err(panic) => resume_unwind(panic),
    };
    result?;
    assert!(
        matches!(rollback, Some(Ok(Ok(_)))),
        "the original read-only workload transaction must drain or its actor be retired"
    );
    Ok(())
}
