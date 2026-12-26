//! From the answers of one YugabyteDB node over the wire to the published report. No capture is built by hand, because a
//! read that didn't say which node it asked looked complete and never became a report.
use super::*;
use crate::TelemetryRequest;
use culprit_model::{derived_diagnosis::DerivedOutputCoverage, limits::OperationGuard};
use culprit_native_collector::collector::{
    analytical::test_support::LocalCaptureFixture,
    outbox::CompletedCaptureBudget,
    synthesis::{AutomaticSynthesis, SynthesisTurn},
};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, connection::ConnectionSpec};
use std::sync::Mutex;

/// What the node says when it's asked at this time. It has one statement.
#[derive(Clone, Copy)]
struct Node {
    clock: &'static str,
    calls: u64,
    busy_ms: f64,
}

fn row(fields: &[(&'static str, &str)]) -> Reply {
    let (names, values) = fields.iter().map(|(name, value)| (*name, (*value).to_owned())).unzip();
    Reply::Rows(names, vec![values])
}

impl Node {
    fn answer(self, sql: &str) -> Reply {
        let now = format!("2020-01-01T{}:00.000000Z", self.clock);
        let (calls, busy_ms) = (self.calls.to_string(), self.busy_ms.to_string());
        let scanned = (self.calls * 50_000).to_string();
        let statement = [("queryid", "7"), ("dbid", "42"), ("userid", "10")];
        let counted = [("calls", &*calls), ("rows", &*calls), ("total_exec_time", &*busy_ms)];
        let docdb = [("docdb_rows_scanned", &*scanned), ("docdb_rows_returned", &*calls)];
        match sql {
            sql if sql.contains("AS compatibility") => row(&[
                ("version", "PostgreSQL 15.2-YB-2025.2.0.0-b0"),
                ("compatibility", "150002"),
                ("database", "shop"),
                ("oid", "42"),
                ("now", &now),
                ("started", "2020-01-01T05:00:00Z"),
                ("global_views", "f"),
                ("statement_schema", "public"),
                ("statement_info", "t"),
                ("cluster_statements", "f"),
                ("metrics", "f"),
                ("rpc_metrics", "f"),
                ("role_oid", "10"),
                ("all_stats", "t"),
            ]),
            sql if sql.contains("AS node") => row(&[("node", "3d2d9e10-555b-4ae2-a683-a8402505e416")]),
            sql if sql.contains("AS backend") => row(&[("backend", "777")]),
            sql if sql.contains("AS trusted") => row(&[("trusted", "true")]),
            sql if sql.contains("AS attname") => {
                let columns = statement.iter().chain(&counted).chain(&docdb).map(|(name, _)| *name);
                let columns = columns.chain(["query", "toplevel"]).map(|name| vec![name.to_owned()]);
                Reply::Rows(vec!["attname"], columns.collect())
            }
            sql if sql.contains("AS statements") => row(&[&[("statements", "1")], &counted[..], &docdb].concat()),
            sql if sql.contains("AS source_text_bytes") => {
                let text = "SELECT line_total FROM public.invoice_lines WHERE invoice_id = $1";
                row(&[&statement[..], &[("sql", text), ("source_text_bytes", &text.len().to_string())]].concat())
            }
            sql if sql.contains("AS observed_at") => {
                let epoch = [("observed_at", &*now), ("all_reset", "2020-01-01T05:10:00Z"), ("removals", "0")];
                row(&[&statement[..], &[("toplevel", "true")], &counted, &docdb, &epoch].concat())
            }
            _ => Reply::Empty,
        }
    }
}

/// Keeps the reports that the collector publishes.
struct Published {
    checks: ChecksSynthesizer,
    reports: Arc<Mutex<Vec<DerivedDiagnosis>>>,
}

impl Synthesizer for Published {
    fn analyzer(&self) -> ComponentVersion {
        self.checks.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.checks.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let synthesis = self.checks.synthesize(input)?;
        self.reports.lock().unwrap().push(synthesis.diagnosis.clone());
        Ok(synthesis)
    }
}

/// The report of the last of these reads.
async fn report(reads: &[(SnapshotDataset, Node)]) -> DerivedDiagnosis {
    let now = Arc::new(Mutex::new(reads[0].1));
    let asked = now.clone();
    let server = Server::start(move |sql| asked.lock().unwrap().answer(sql)).await;
    let provider = crate::registry::provider(&ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(server.port),
        user: Some("monitor".into()),
        database: Some("shop".into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    })
    .unwrap();

    let reports = Arc::new(Mutex::new(Vec::new()));
    let checks = super::operational_tests::policy();
    let published = Arc::new(Published { checks, reports: reports.clone() });
    let automatic = AutomaticSynthesis::new(published, CompletedCaptureBudget::default()).unwrap();
    let mut kept: Option<LocalCaptureFixture> = None;
    for (dataset, node) in reads {
        *now.lock().unwrap() = *node;
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(*dataset),
            budget: CollectionBudget::default(),
        };
        let telemetry = provider.telemetry().unwrap();
        let mut source = telemetry.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
        let initial = source.describe().await.unwrap();
        let CollectionRead::Page { records, next_cursor: None } =
            source.read_page(dataset.stream(), None).await.unwrap()
        else {
            panic!("one statement fits on a page")
        };
        let completed = initial.completed(source.finish().await.unwrap()).unwrap().expect("the node didn't change");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        match &mut kept {
            Some(kept) => drop(Box::pin(kept.append_original(completed, records)).await),
            None => {
                let first = LocalCaptureFixture::with_automatic_synthesis(completed, records, &automatic);
                kept = Some(Box::pin(first).await);
            }
        }
    }

    let mut outbox = kept.unwrap().outbox.take().unwrap();
    loop {
        let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        let turn = outbox.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap();
        let SynthesisTurn::Committed { queue_retired, .. } = turn else { break };
        assert!(queue_retired);
    }
    reports.lock().unwrap().pop().expect("the last read became a report")
}

const fn at(clock: &'static str, calls: u64, busy_ms: f64) -> Node {
    Node { clock, calls, busy_ms }
}

#[tokio::test]
async fn the_statement_counters_of_a_node_become_a_report_that_names_the_heavy_statement() {
    let (texts, counters) = (SnapshotDataset::StatementDefinitions, SnapshotDataset::StatementCounters);
    let busy =
        [(texts, at("11:15", 1, 10.0)), (counters, at("11:45", 24, 750.0)), (counters, at("12:00", 424, 800_750.0))];
    let report = report(&busy).await;
    let description = &report.description;
    assert_eq!(description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(description.inputs.len(), 3, "the read, the one before it and the texts");
    assert!(!report.findings.is_empty(), "a statement that kept the node busy nearly all the time");
}

#[tokio::test]
async fn a_node_with_little_work_publishes_nothing() {
    let (texts, counters) = (SnapshotDataset::StatementDefinitions, SnapshotDataset::StatementCounters);
    let quiet = [(texts, at("11:15", 1, 1.0)), (counters, at("11:45", 24, 12.0)), (counters, at("12:00", 48, 24.0))];
    let report = report(&quiet).await;
    assert_eq!(report.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
