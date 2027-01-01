//! A real node says who worked there. Its documentation doesn't say which release knows the memory of a process and the part
//! of the table that a call went to, so this runs on each of them.
use super::*;
use culprit_read::NativeFrozenCapture;
use culprit_yugabyte_knowledge::node_work::{NodeTrouble, NodeWork, NodeWorkRequest, NodeWorker};
use culprit_yugabyte_provider::native_test_support as native;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio_postgres::Client;

const IMPORT: &str = "culprit_nightly_import";
const SHOP: &str = "culprit_shop";
const REPORT: &str = "culprit_report";

async fn session(provider: &YugabyteBinding, application: &str) -> Client {
    let connector = culprit_yugabyte_provider::native_test_connector(&spec(), provider.0.engine()).unwrap();
    let client = connector.connect_unsettled_for_test(culprit_pgwire_host::INTERACTIVE).await.unwrap();
    // The connector opens every session read-only and with the time limit of a person's read. These write, and one sorts for
    // as long as the node is asked.
    let setup =
        format!("SET default_transaction_read_only=off; SET statement_timeout=0; SET application_name='{application}'");
    client.batch_execute(&setup).await.unwrap();
    client
}

async fn asked(provider: &YugabyteBinding, request: NodeWorkRequest) -> NodeWork {
    let mut reader = provider.0.read_node_work(request, &CollectionBudget::default(), Default::default());
    let read = reader.observe().await;
    let is_same = reader.verify().await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(is_same.unwrap(), "the session ended meanwhile");
    read.unwrap().work
}

#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn a_node_names_who_kept_its_storage_busy_and_who_had_its_memory() {
    let provider = binding(&spec()).unwrap();
    let observer = session(&provider, "culprit_observer").await;
    observer.batch_execute("DROP TABLE IF EXISTS public.node_work").await.unwrap();
    // A sample names one tablet. With several, with those of a sequence or with those that keep the state of a transaction,
    // the samples of ten seconds can say that two sessions with the same work never met.
    observer.batch_execute("CREATE TABLE public.node_work(note text) SPLIT INTO 1 TABLETS").await.unwrap();
    // Both are the same query for the node, because only the value differs and not its type. The rows are short, because the
    // node keeps its data in memory here and takes no more writes once that is nearly full.
    let insert = |sleeps: &str| {
        format!(
            "INSERT INTO public.node_work(note) SELECT md5(n::text) \
             FROM generate_series(1,2000) n,pg_sleep({sleeps})"
        )
    };
    // It keeps what it has sorted until the node has answered.
    let sort = "SELECT count(CASE WHEN n=1 THEN pg_sleep(12) END) FROM (SELECT n,md5(n::text)||repeat('y',60) AS note \
                FROM generate_series(1,500000) n ORDER BY note OFFSET 0) AS sorted";
    let ended = Arc::new(AtomicBool::new(false));
    // While the node is asked, the busiest session of the import runs something else, and another one of it goes on.
    let [pauses, has_paused] = [(); 2].map(|()| Arc::new(AtomicBool::new(false)));
    let mut clients = vec![];
    let all = [
        (IMPORT, insert("0.0"), true),
        (IMPORT, insert("0.5"), false),
        (SHOP, insert("0.0"), false),
        (REPORT, sort.into(), false),
    ];
    for (application, statement, is_busiest) in all {
        let client = session(&provider, application).await;
        client.batch_execute("SET work_mem='256MB'; SET yb_disable_transactional_writes=on").await.unwrap();
        let [ended, pauses, has_paused] = [&ended, &pauses, &has_paused].map(Arc::clone);
        clients.push(tokio::spawn(async move {
            while !ended.load(Relaxed) {
                let is_pause = is_busiest && pauses.load(Relaxed);
                if is_busiest {
                    has_paused.store(is_pause, Relaxed);
                }
                client.batch_execute(if is_pause { "SELECT pg_sleep(0.2)" } else { &statement }).await.unwrap();
            }
            client
        }));
    }

    let node = native::read_probe(&observer).await.unwrap().node.expect("the node shows its name");
    let [from, until] = ["clock_timestamp()-interval '10 seconds'", "clock_timestamp()"].map(native::timestamp);
    let sql = format!(
        "SELECT h.root_request_id::text AS request,{from} AS begun,{until} AS now
        FROM pg_catalog.yb_active_session_history h JOIN pg_catalog.pg_stat_activity a USING(pid)
        WHERE a.application_name='{SHOP}' AND h.wait_event_component='TServer' AND h.wait_event_aux IS NOT NULL
        ORDER BY h.sample_time DESC LIMIT 1"
    );
    let mut looks = 0;
    let (storage, memory) = loop {
        // The node takes a sample once a second.
        tokio::time::sleep(Duration::from_secs(10)).await;
        looks += 1;
        // A call that no sample of these seconds has with its tablet can be in the next ones.
        let Some(row) = culprit_pgwire_host::query_one(&observer, &sql).await.unwrap() else {
            assert!(looks < 6, "the node samples the calls");
            continue;
        };
        let request = |trouble| NodeWorkRequest {
            node: node.clone(),
            from: row.string("begun"),
            until: row.string("now"),
            trouble,
        };
        pauses.store(true, Relaxed);
        while !has_paused.load(Relaxed) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The first pause has to reach the node.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let storage = asked(&provider, request(NodeTrouble::SlowStorage { request_id: row.string("request") })).await;
        pauses.store(false, Relaxed);
        // Not every sample says to which tablet a call went, so in ten seconds the node can have none of the import that does.
        // It can also have none of the session that works less, and that one can be between two statements as well.
        let is_import = |worker: &&NodeWorker| worker.client.application.as_deref() == Some(IMPORT);
        let is_whole =
            |import: &NodeWorker| import.same_tablets.is_some() && import.sessions == 2 && import.statement.is_some();
        if storage.workers.iter().find(is_import).is_some_and(is_whole) || looks == 6 {
            break (storage, asked(&provider, request(NodeTrouble::KilledProcess { query_id: None })).await);
        }
    };
    ended.store(true, Relaxed);
    for client in clients {
        client.await.unwrap();
    }
    observer.batch_execute("DROP TABLE public.node_work").await.unwrap();

    let of = |work: &NodeWork, application: &str| {
        let found = work.workers.iter().find(|worker| worker.client.application.as_deref() == Some(application));
        found.unwrap_or_else(|| panic!("nobody names {application}: {work:?}")).clone()
    };
    let import = of(&storage, IMPORT);
    assert_eq!(import.client.user.as_deref(), Some("yugabyte"));
    assert_eq!(import.same_tablets, Some(true), "both write to the same tablet: {storage:?}");
    assert!(import.started_at.is_some() && import.client.host.is_some(), "{import:?}");
    assert_eq!(import.sessions, 2, "{import:?}");
    let shown = import.statement.as_ref().and_then(|statement| statement.shown_text());
    let shown = shown.unwrap_or_else(|| panic!("one of its sessions still runs it: {import:?}"));
    assert!(shown.starts_with("INSERT INTO public.node_work"), "{shown}");
    let report = of(&memory, REPORT);
    assert!(report.amount.get() > 64 << 20, "it sorts half a million rows in memory: {memory:?}");
    assert_eq!(memory.workers[0].client.application.as_deref(), Some(REPORT), "the largest first: {memory:?}");
}
