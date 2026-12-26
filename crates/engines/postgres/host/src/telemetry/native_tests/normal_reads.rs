//! Genuine normal reads use the existing nonce admission and fixture lifecycle.

use super::owned_fixture;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_pgwire_host::{ApplicationReadScope, COLLECTOR, NativeRead, QueryRead, ReadSession};
use culprit_portable_roster::engine_ids;
use culprit_postgres_provider::native_test_support::case;
use culprit_protocol::text_query::MeteredQuery as _;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

mod snapshot;

async fn specification(cancel: &CancellationToken) -> culprit_protocol::connection::ConnectionSpec {
    case::require_active(cancel).unwrap();
    owned_fixture::specification(&super::spec().database.unwrap(), CollectionBudget::default()).await
}
#[tokio::test]
#[ignore = "requires the existing nonce-owned PostgreSQL supervisor fixture"]
async fn owned_normal_factory_probe_and_snapshot_settle_their_original_native_readers() {
    Box::pin(snapshot::run()).await;
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned PostgreSQL supervisor fixture"]
async fn owned_normal_native_parameters_sqlstate_and_trust_cleanup_keep_one_original_session() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let cancel = CancellationToken::new();
    let specification = specification(&cancel).await;
    let connection = {
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        culprit_postgres_provider::native_test_support::inspection::connector(&specification, owner)
    }
    .unwrap();
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + Duration::from_secs(15));
    let mut reader = ReadSession::application(connection.clone(), COLLECTOR, scope);
    let names = vec!["ordinary_name".to_owned(), "x'; SELECT pg_catalog.pg_sleep(30); --".to_owned()];
    let completed = case::finish(Duration::from_secs(20),&cancel,async {
        let result = async {
            let settings = case::admitted(&cancel,reader.query("SELECT current_setting('statement_timeout') AS statement_limit,current_setting('lock_timeout') AS lock_limit,current_setting('default_transaction_read_only') AS read_only,current_setting('search_path') AS path,current_setting('work_mem') AS work_mem,pg_backend_pid()::text AS pid",1)).await?;
            let parameters = case::admitted(&cancel,reader.query_text_array("SELECT p.name::text AS name,pg_backend_pid() AS pid FROM unnest($1::text[]) WITH ORDINALITY AS p(name,ordinal) ORDER BY p.ordinal",names.clone(),2)).await?;
            let prerequisite = case::admitted(&cancel,async { Ok(reader.query_with_state("DO $culprit$ BEGIN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='owned prerequisite state'; END $culprit$",1).await) }).await?;
            let synchronized = case::admitted(&cancel,reader.query("SELECT pg_backend_pid()::text AS pid",1)).await?;
            case::admitted(&cancel,culprit_postgres_provider::native_test_support::inspection::begin(&mut reader,false)).await?;
            let local_memory = if settings.first().and_then(|row|row.text("work_mem")).as_deref()==Some("1MB") { "2MB" } else { "1MB" };
            let local_sql = if local_memory=="1MB" { "SET LOCAL work_mem = '1MB'" } else { "SET LOCAL work_mem = '2MB'" };
            case::admitted(&cancel,reader.batch_execute(local_sql)).await?;
            let transaction = case::admitted(&cancel,reader.query("SELECT current_setting('transaction_read_only') AS read_only,current_setting('work_mem') AS work_mem,pg_backend_pid()::text AS pid",1)).await?;
            case::require_active(&cancel)?;
            culprit_pgwire_host::trust::end(&mut reader).await?;
            let released = case::admitted(&cancel,reader.query("SELECT pg_backend_pid()::text AS pid,current_setting('work_mem') AS work_mem",1)).await?;
            Ok::<_,culprit_model::error::Error>((settings,parameters,prerequisite,synchronized,transaction,released,local_memory))
        }.await;
        let shutdown = reader.close().await;
        (result,shutdown,reader.queries(),culprit_core::telemetry::ReadWorkMetrics::from(reader.metrics().unwrap()))
    }).await;
    let (result, shutdown, queries, metrics) = completed.value;
    assert!(!completed.deadline_reached);
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(connection.source_shutdown(), SourceShutdown::Quiescent);
    owned_fixture::assert_settled(&metrics, queries);
    assert_eq!(queries, 12, "one setup plus eleven explicit native query/control batches");
    let (settings, parameters, prerequisite, synchronized, transaction, released, local_memory) = result.unwrap();
    let pid = settings[0].text("pid").unwrap();
    assert_eq!(settings[0].text("statement_limit").as_deref(), Some("20s"));
    assert_eq!(settings[0].text("lock_limit").as_deref(), Some("2s"));
    assert_eq!(settings[0].text("read_only").as_deref(), Some("on"));
    assert_eq!(settings[0].text("path").as_deref(), Some("pg_catalog, pg_temp"));
    assert_eq!(parameters.len(), names.len());
    for (row, name) in parameters.iter().zip(names) {
        assert_eq!(row.try_get::<_, String>("name").unwrap(), name);
        assert_eq!(row.try_get::<_, i32>("pid").unwrap().to_string(), pid);
    }
    let Err(failure) = prerequisite else { panic!("a genuine native prerequisite error is required") };
    assert_eq!(failure.sql_state.as_ref().map(|state| state.code()), Some("55000"));
    for row in [&synchronized[0], &transaction[0], &released[0]] {
        assert_eq!(row.text("pid").as_deref(), Some(pid.as_str()));
    }
    assert_eq!(transaction[0].text("read_only").as_deref(), Some("on"));
    assert_eq!(transaction[0].text("work_mem").as_deref(), Some(local_memory));
    assert_eq!(
        released[0].text("work_mem"),
        settings[0].text("work_mem"),
        "the original transaction rollback restores the native session value"
    );
    let id = digest(culprit_pgwire_host::connect::session_setup(COLLECTOR).as_bytes());
    assert_eq!(metrics.templates.iter().find(|template| template.template_id == id).unwrap().completed_tasks, 1);
    assert_eq!(metrics.templates.iter().map(|template| template.failures).sum::<u32>(), 1);
}
#[tokio::test]
#[ignore = "requires the existing nonce-owned PostgreSQL supervisor fixture"]
async fn owned_normal_dropped_query_has_ended_on_the_server_before_the_next_one_starts() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let cancel = CancellationToken::new();
    let specification = specification(&cancel).await;
    let connection = {
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        culprit_postgres_provider::native_test_support::inspection::connector(&specification, owner)
    }
    .unwrap();
    // Enough for another login. Without that time the next query is refused, however the first one ended.
    let scope = ApplicationReadScope::until(tokio::time::Instant::now() + Duration::from_secs(30));
    let mut reader = ReadSession::application(connection.clone(), COLLECTOR, scope);
    let completed = case::finish(Duration::from_secs(35), &cancel, async {
        let result = async {
            let first = case::admitted(&cancel, reader.query("SELECT pg_backend_pid()::text AS pid", 1)).await?;
            let first = first[0].text("pid").expect("the server names its own process");
            case::require_active(&cancel)?;
            let dropped =
                tokio::time::timeout(Duration::from_millis(100), reader.query("SELECT pg_catalog.pg_sleep(30)", 1))
                    .await
                    .is_err();
            let before = reader.queries();
            let running = format!(
                "SELECT pg_backend_pid()::text AS pid,EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity
                    WHERE pid={first} AND state='active')::text AS first_still_runs"
            );
            let next = case::admitted(&cancel, reader.query(&running, 1)).await?;
            Ok::<_, culprit_model::error::Error>((dropped, before, first, next, reader.queries()))
        }
        .await;
        let shutdown = reader.close().await;
        (result, shutdown, reader.queries(), culprit_core::telemetry::ReadWorkMetrics::from(reader.metrics().unwrap()))
    })
    .await;
    let (result, shutdown, queries, metrics) = completed.value;
    assert!(!completed.deadline_reached);
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(connection.source_shutdown(), SourceShutdown::Quiescent);
    owned_fixture::assert_settled(&metrics, queries);
    let (dropped, before, first, next, after) = result.unwrap();
    assert!(dropped);
    assert_eq!(next[0].text("first_still_runs").as_deref(), Some("false"));
    assert_ne!(next[0].text("pid"), Some(first), "a late request to stop could still hit the first session");
    assert_eq!((queries, before, after), (5, 3, 5), "the new session has a setup of its own");
    assert_eq!(metrics.templates.iter().map(|template| template.cancellations).sum::<u32>(), 1);
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned PostgreSQL supervisor fixture"]
async fn owned_parameterized_native_rows_obey_each_original_row_and_value_byte_bound() {
    let roster = culprit_postgres_provider::native_test_support::inspection::roster();
    let cancel = CancellationToken::new();
    let specification = specification(&cancel).await;
    for (values, limit, expected) in [
        (vec!["first".to_owned(), "second".to_owned()], 1, CollectionStop::RowLimit),
        (vec!["x".repeat(1025)], 1, CollectionStop::ByteLimit),
    ] {
        case::require_active(&cancel).unwrap();
        let scope = ApplicationReadScope::until(tokio::time::Instant::now() + Duration::from_secs(10));
        let mut reader = ReadSession::new(
            {
                let owner = roster.require(&engine_ids::POSTGRES).unwrap();
                culprit_postgres_provider::native_test_support::inspection::connector(&specification, owner)
            }
            .unwrap(),
            CollectionBudget { page_bytes: 1024, ..Default::default() },
        )
        .under_scope(scope);
        let result = case::admitted(
            &cancel,
            reader.query_text_array("SELECT v.name::text AS name FROM unnest($1::text[]) AS v(name)", values, limit),
        )
        .await;
        let shutdown = reader.close().await;
        let metrics = culprit_core::telemetry::ReadWorkMetrics::from(reader.metrics().unwrap());
        assert_eq!(shutdown, SourceShutdown::Quiescent);
        owned_fixture::assert_settled(&metrics, reader.queries());
        assert_eq!(reader.queries(), 2);
        let Err(error) = result else { panic!("bounded native row mode must refuse excess data") };
        assert_eq!(CollectionStop::from_error(&error), expected);
    }
}
