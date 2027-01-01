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
    let insert = "INSERT INTO public.node_work(note) SELECT repeat(md5(n::text),10) FROM generate_series(1,2000) n";
    // It keeps what it has sorted until the node has answered.
    let sort = "SELECT count(CASE WHEN n=1 THEN pg_sleep(12) END) FROM (SELECT n,md5(n::text)||repeat('y',60) AS note \
                FROM generate_series(1,500000) n ORDER BY note OFFSET 0) AS sorted";
    let ended = Arc::new(AtomicBool::new(false));
    let mut clients = vec![];
    for (application, statement) in [(IMPORT, insert), (SHOP, insert), (REPORT, sort)] {
        let client = session(&provider, application).await;
        client.batch_execute("SET work_mem='256MB'; SET yb_disable_transactional_writes=on").await.unwrap();
        let ended = ended.clone();
        clients.push(tokio::spawn(async move {
            while !ended.load(Relaxed) {
                client.batch_execute(statement).await.unwrap();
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
        let storage = asked(&provider, request(NodeTrouble::SlowStorage { request_id: row.string("request") })).await;
        // Not every sample says to which tablet a call went, so in ten seconds the node can have none of the import that does.
        let is_import = |worker: &&NodeWorker| worker.client.application.as_deref() == Some(IMPORT);
        let knows_its_tablets =
            storage.workers.iter().find(is_import).is_some_and(|import| import.same_tablets.is_some());
        if knows_its_tablets || looks == 6 {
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
    let shown = import.statement.as_ref().and_then(|statement| statement.shown_text()).unwrap();
    assert!(shown.starts_with("INSERT INTO public.node_work"), "{shown}");
    let report = of(&memory, REPORT);
    assert!(report.amount.get() > 64 << 20, "it sorts half a million rows in memory: {memory:?}");
    assert_eq!(memory.workers[0].client.application.as_deref(), Some(REPORT), "the largest first: {memory:?}");
}
