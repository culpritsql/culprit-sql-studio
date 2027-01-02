//! What a read still knows if a node of the cluster hangs.
use super::{super::YugabyteBinding, CLUSTER, Endpoint, names::connect, pause_fixture_node, spec, whole::whole};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::{ObservationBody, telemetry::*};
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_yugabyte_knowledge::long_waits::LONG_WAITS_SOURCE;
use culprit_yugabyte_provider::{YugabyteProvider, native_test_support as native};
use std::time::Duration;

/// A session that writes, for as long as it takes.
async fn writer() -> tokio_postgres::Client {
    let client = connect(Endpoint::First).await.unwrap();
    client.batch_execute("SET default_transaction_read_only=off; SET statement_timeout=0").await.unwrap();
    client
}

/// The rows of an operational read of the first node, each with the name of its source. Without the name of a node that hangs,
/// the first read can come to it before the others, and then it has no time for them. The next one asks it last.
async fn later_read(budget: CollectionBudget) -> Vec<(String, NativeCounterSet)> {
    let provider = YugabyteProvider::new(&spec(Endpoint::First, "culprit_cluster_monitor")).unwrap();
    let provider = YugabyteBinding::bind(provider);
    read(&provider, budget.clone()).await;
    whole("the long waits", async || {
        let rows = read(&provider, budget.clone()).await;
        let wait = rows.iter().find(|(source, _)| source == LONG_WAITS_SOURCE).map(|(_, row)| &row.properties);
        let unheard = wait.filter(|said| said.get("not-known-because").is_some_and(|why| why == "no-answer"));
        match unheard.map(|said| format!("{said:?}")) {
            Some(lacks) => Err(lacks),
            None => Ok(rows),
        }
    })
    .await
}

async fn read(provider: &dyn TelemetryProvider, budget: CollectionBudget) -> Vec<(String, NativeCounterSet)> {
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    source.describe().await.unwrap();
    let (mut rows, mut cursor) = (vec![], None);
    loop {
        let stream = SnapshotDataset::Operational.stream();
        let CollectionRead::Page { records, next_cursor } = source.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("an operational read has pages")
        };
        rows.extend(records.into_iter().filter_map(|record| match record {
            TelemetryRecord::Operational(row) => match row.body {
                ObservationBody::CounterSet(point) => Some((row.source.as_str().to_owned(), *point)),
                _ => None,
            },
            _ => None,
        }));
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    source.finish().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    rows
}

/// A row whose tablet the second node leads. The server spreads the tablets over its nodes, and that can take a moment.
async fn on_the_second_node(client: &tokio_postgres::Client) -> i32 {
    let sql = "SELECT h.id FROM public.cluster_held h JOIN yb_tablet_metadata t ON t.relname='cluster_held' \
        AND yb_hash_code(h.id)>=COALESCE(t.start_hash_code,0) AND yb_hash_code(h.id)<COALESCE(t.end_hash_code,65536) \
        WHERE t.leader LIKE 'culprit-yb-cluster-2:%' LIMIT 1";
    for _ in 0..60 {
        if let Some(row) = client.query_opt(sql, &[]).await.unwrap() {
            return row.get(0);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("the second node leads no tablet of this table");
}

/// A request waits for a row that another transaction holds on the second node, and then the third one freezes. Only the
/// second one knows the reason, and its answer has to count. A release without views of the whole cluster asks nobody.
#[tokio::test]
#[ignore = "pauses only the labelled disposable cluster node; requires CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_a_node_that_hangs_costs_only_its_own_answer() {
    let _fixture = CLUSTER.lock().await;
    let silent = Endpoint::Third.node();
    let holder = writer().await;
    let asks_others = native::read_probe(&holder).await.unwrap().has_global_views;
    holder
        .batch_execute(
            "DROP TABLE IF EXISTS public.cluster_held; \
             CREATE TABLE public.cluster_held (id int PRIMARY KEY, changes int NOT NULL) SPLIT INTO 12 TABLETS; \
             INSERT INTO public.cluster_held SELECT n,0 FROM generate_series(1,200) n",
        )
        .await
        .unwrap();
    let id = on_the_second_node(&holder).await;
    let change = format!("UPDATE public.cluster_held SET changes=changes+1 WHERE id={id}");
    holder.batch_execute(&format!("BEGIN; {change}")).await.unwrap();
    let waiting = writer().await;
    let waits = tokio::spawn(async move { waiting.batch_execute(&change).await });
    // A wait counts from five seconds on.
    tokio::time::sleep(Duration::from_secs(15)).await;

    let paused = pause_fixture_node();
    // With six seconds, the first node says which one is silent. A target without a budget gives it five, and then it can't.
    let own = CollectionBudget { statement_timeout_ms: 6_000, ..Default::default() };
    let mut answers = vec![];
    for (limit, budget) in [("its own limit", own), ("no budget", CollectionBudget::default())] {
        answers.push((limit, later_read(budget).await));
    }
    drop(paused);
    holder.batch_execute("ROLLBACK").await.unwrap();
    waits.await.unwrap().unwrap();
    holder.batch_execute("DROP TABLE public.cluster_held").await.unwrap();

    for (limit, rows) in answers {
        let of = |name: &str| rows.iter().filter(|(source, _)| source == name).map(|(_, row)| row).collect::<Vec<_>>();
        assert!(!of("pg_stat_database").is_empty(), "{limit}: the rest of the read has to be there");
        let [wait] = of(LONG_WAITS_SOURCE)[..] else { panic!("{limit}: one request waited, not {rows:#?}") };
        let said = |name: &str| wait.properties.get(name).map(String::as_str);
        println!("{limit}: {:?}", wait.properties);
        if !asks_others {
            assert_eq!((said("not-known-because"), said("silent-nodes")), (Some("no-view"), None), "{limit}");
            continue;
        }
        assert_eq!((said("waited-for"), said("not-known-because")), (Some("held-row"), None), "{limit}");
        let named = said("silent-nodes").unwrap_or_else(|| panic!("{limit}: nobody says that a node is silent"));
        assert!(named.starts_with(&silent) && !named.contains(','), "{limit}: {named}, and only {silent} is frozen");
    }
}
