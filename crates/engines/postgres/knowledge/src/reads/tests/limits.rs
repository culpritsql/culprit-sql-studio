//! On a small server a limit keeps every row, and nobody notices which ones it leaves out on a large one.
use super::*;
use crate::{
    family::sql_lint::limits_without_an_order,
    probe::{Probe, StatementsAccess, decode_probe, statements_access_sql, statements_relation},
    reads::{operations, signals, snapshot::Scan, timescale, workload::WorkloadPlanner},
    scan::{ScanCatalog, ScanOperations},
    statements::recorded::NativeColumns,
};
use culprit_model::{Environment, snapshot_options::SnapshotOptions};
use culprit_protocol::text_query::scripted::Reader;
use std::{collections::BTreeMap, time::Instant};

/// A part of each query that has a limit and no order, and why it needs none.
const NEED_NO_ORDER: &[(&str, &str)] = &[
    ("c.relkind IN ('r', 'm'", "Any relation gives a valid date, so it doesn't matter which ones are looked at."),
    ("ih.inhrelid =", "A partition has one parent."),
    ("d.deptype IN ('a', 'i')", "A sequence belongs to one column."),
    ("FROM pg_catalog.pg_stat_database s WHERE s.datid=", "The view has one row of each database."),
    (r#"SELECT 1 FROM "public"."pg_stat_statements""#, "Any row shows that the view can be read."),
    ("FROM timescaledb_information.hypertables h", "With more rows than the limit the read fails as a whole."),
    ("s.toplevel=", "One statement is asked for. A second row shows that it isn't the only one."),
    (
        r#""pg_stat_statements"(false) s WHERE"#,
        "A server with more statements than the read takes is asked for the most expensive.",
    ),
    ("FROM pg_catalog.pg_stat_progress_", "A session does one such work at a time."),
    ("JOIN owner_context c ON c.owner_pid=a.pid", "Each of the blockers that are asked for has one session."),
    ("WHERE pid=1 AND", "One session is asked for."),
    ("WHERE backend_type='startup'", "A standby has one startup process."),
    ("SELECT 1 FROM recovery_edges", "They are only counted, to say that there are more than the answer names."),
    ("FROM pg_catalog.pg_stat_wal_receiver", "A server has one WAL receiver."),
    ("t.locktype = 'tuple'", "A session waits for one row at a time, so it has at most one such lock."),
    (") native_memory", "With more rows than the limit the read fails as a whole."),
];

struct NoPlans;

#[async_trait::async_trait]
impl WorkloadPlanner for NoPlans {
    async fn plan<R: QueryRead>(&self, _: &mut R, _: &str, _: u32, _: bool) -> Result<String> {
        unreachable!("no statement was listed")
    }
}

/// What a scan asks a server with every extension that it knows. None of the answers has a row.
async fn sent_by_a_scan(release: &Release) -> Vec<String> {
    let owner = crate::reads::fixture_owner();
    let relation = || statements_relation("public", owner.spec()).unwrap();
    let statements = StatementsAccess::Usable { relation: relation(), info: Ok(None), parallel_workers: true };
    let answered = decode_probe(&Row::from_fields([]), "", owner).probe;
    let probe = Probe {
        version_num: version_of(release),
        privileged: true,
        timescale_schema: Some("public".into()),
        statements,
        ..answered
    };
    let options = SnapshotOptions::default();
    let environment = Environment::Local;
    let scan =
        Scan { connection: "", environment, host: "", port: 5432, started: Instant::now(), probe, options: &options };
    let mut reader = Reader { replies: vec![Ok(vec![]); 200].into(), ..Reader::default() };
    let mut workload = scan.workload(&mut reader, &NoPlans).await.unwrap().map(|collected| collected.workload);
    scan.catalog(&mut reader).await;
    scan.server(&mut reader).await;
    let (mut catalog, mut operational) = (ScanCatalog::default(), ScanOperations::default());
    operations::collect(&mut reader, scan.probe.version_num, "shop").await;
    signals::collect(&mut reader, &scan.probe, &mut catalog, &mut workload, &mut vec![], &mut None).await;
    timescale::collect(&mut reader, &scan.probe, &mut catalog, &mut operational, &mut workload).await;
    // These are sent before a scan, after an answer with a row, or when somebody opens a page or a statement.
    let columns = NativeColumns { schema: "public".into(), toplevel: true, stats_since: true };
    reader.calls.extend([
        statements_access_sql(&relation()),
        crate::memory::query(crate::memory::MAX_ALLOCATIONS),
        crate::lock_capture::LOCK_WAITS_SQL.into(),
        crate::interactive::recorded_indexes_sql(),
        columns.query(owner.spec()).unwrap(),
    ]);
    reader.calls
}

#[tokio::test]
async fn every_limit_has_an_order_or_a_reason() {
    let mut statements = BTreeMap::new();
    for release in RELEASES {
        for read in READS {
            let sent = read.statements(&version_of(release)).into_iter().flatten();
            statements.extend(sent.map(|sql| (sql, format!("{} on {}", read.id, release.name))));
        }
        let sent = sent_by_a_scan(release).await;
        statements.extend(sent.into_iter().map(|sql| (sql, format!("a scan of {}", release.name))));
    }
    let (mut mistakes, mut used) = (BTreeSet::new(), BTreeSet::new());
    for (sql, sender) in &statements {
        for query in limits_without_an_order(sql) {
            match NEED_NO_ORDER.iter().find(|(part, _)| query.contains(part)) {
                Some((part, _)) => _ = used.insert(*part),
                None => _ = mistakes.insert(format!("{sender}: {query}")),
            }
        }
    }
    for mistake in &mistakes {
        println!("MISTAKE {mistake}\n");
    }
    assert!(mistakes.is_empty());
    let unused: Vec<_> = NEED_NO_ORDER.iter().filter(|(part, _)| !used.contains(part)).collect();
    assert!(unused.is_empty(), "no statement needs these any more: {unused:#?}");
}
