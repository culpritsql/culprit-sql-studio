//! From the answers of one YugabyteDB node over the wire to the published report. No capture is built by hand, because a
//! read that didn't say which node it asked looked complete and never became a report.
use super::*;
use crate::TelemetryRequest;
use culprit_model::{Severity, derived_diagnosis::DerivedOutputCoverage, finding::Actionability};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, connection::ConnectionSpec};
use std::sync::Mutex;

/// What the node says when it's asked at this time. It has one statement, and the plan that this one used last.
#[derive(Clone, Copy)]
struct Node {
    clock: &'static str,
    calls: u64,
    busy_ms: f64,
    plan: &'static str,
}

const READS_THE_WHOLE_TABLE: &str = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"invoice_lines","Schema":"public",
    "Alias":"invoice_lines","Startup Cost":0.0,"Total Cost":5000.0,"Plan Rows":10,"Plan Width":8,
    "Storage Filter":"(invoice_id = 7)"}}]"#;
const USES_AN_INDEX: &str = r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"invoice_lines","Schema":"public",
    "Alias":"invoice_lines","Index Name":"ix_invoice_lines_invoice","Startup Cost":0.0,"Total Cost":5.0,"Plan Rows":10,
    "Plan Width":8,"Index Cond":"(invoice_id = 7)"}}]"#;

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
        let on_disk = ["temp_blks_read", "temp_blks_written", "temp_blk_read_time", "temp_blk_write_time"];
        let on_disk = on_disk.map(|counter| (counter, "0"));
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
                let columns = statement.iter().chain(&counted).chain(&docdb).chain(&on_disk).map(|(name, _)| *name);
                let columns = columns.chain(["query", "toplevel"]).map(|name| vec![name.to_owned()]);
                Reply::Rows(vec!["attname"], columns.collect())
            }
            sql if sql.contains("AS planid") => {
                let used = [("first_used", "2020-01-01T06:00:00.000000Z"), ("last_used", &*now)];
                let size = self.plan.len().to_string();
                let plan =
                    [("planid", "70"), ("mean_ms", "1"), ("max_ms", "2"), ("plan_bytes", &*size), ("plan", self.plan)];
                row(&[&statement[..], &[("calls", &*calls)], &used, &plan].concat())
            }
            sql if sql.contains("AS statements") => {
                row(&[&[("statements", "1")], &counted[..], &docdb, &on_disk].concat())
            }
            sql if sql.contains("AS source_text_bytes") => {
                let text = "SELECT line_total FROM public.invoice_lines WHERE invoice_id = $1";
                let size = text.len().to_string();
                row(&[&statement[..], &[("toplevel", "true"), ("sql", text), ("source_text_bytes", &size)]].concat())
            }
            sql if sql.contains("AS observed_at") => {
                let epoch = [("observed_at", &*now), ("all_reset", "2020-01-01T05:10:00Z"), ("removals", "0")];
                let block = [("toplevel", "true"), ("temp_block_bytes", "8192")];
                row(&[&statement[..], &block, &counted, &docdb, &on_disk, &epoch].concat())
            }
            _ => Reply::Empty,
        }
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

    let mut captures = Vec::new();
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
        captures.push((completed, records));
    }
    published_reports::reports(captures).await.pop().expect("the last read became a report")
}

/// How much the only statement of the node matters, if the report names it.
fn heavy_statement(report: &DerivedDiagnosis) -> Option<(Severity, Actionability)> {
    let found = report.findings.iter().find(|found| found.finding.check == "heavy-query")?;
    Some((found.finding.severity, found.finding.actionability))
}

const fn at(clock: &'static str, calls: u64, busy_ms: f64) -> Node {
    Node { clock, calls, busy_ms, plan: USES_AN_INDEX }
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
    let rank = (Severity::High, Actionability::NeedsAttention);
    assert_eq!(heavy_statement(&report), Some(rank), "it kept the node busy nearly all the time");
}

/// Every node has a statement that costs most, so that alone is no reason to look at it.
#[tokio::test]
async fn the_heaviest_statement_of_a_node_with_little_work_needs_no_attention() {
    let (texts, counters) = (SnapshotDataset::StatementDefinitions, SnapshotDataset::StatementCounters);
    let quiet = [(texts, at("11:15", 1, 1.0)), (counters, at("11:45", 24, 12.0)), (counters, at("12:00", 48, 24.0))];
    let report = report(&quiet).await;
    assert_eq!(report.description.output_coverage.findings, DerivedOutputCoverage::Evaluated);
    assert_eq!(heavy_statement(&report), Some((Severity::Low, Actionability::OptionalImprovement)));
}

/// The node keeps the plans of its statements. Until now nobody looked at them, so three checks never ran on YugabyteDB.
#[tokio::test]
async fn a_heavy_statement_is_judged_by_the_plan_that_its_node_used_last() {
    let counters = SnapshotDataset::StatementCounters;
    for (plan, is_reported) in [(READS_THE_WHOLE_TABLE, true), (USES_AN_INDEX, false)] {
        let reads = [
            (SnapshotDataset::StatementDefinitions, at("11:15", 1, 10.0)),
            (SnapshotDataset::RetainedPlans, Node { plan, ..at("11:20", 1, 10.0) }),
            (counters, at("11:45", 24, 750.0)),
            (counters, at("12:00", 424, 800_750.0)),
        ];
        let report = report(&reads).await;
        assert_eq!(report.description.inputs.len(), 4, "the read, the one before it, the texts and the plans");
        let found = report.findings.iter().find(|row| row.finding.check == "filtered-scan");
        assert_eq!(found.is_some(), is_reported, "{:?}", report.findings);
        let Some(found) = found else { continue };
        let [_, text, _, plan] = found.inputs.as_slice() else { panic!("{:?}", found.inputs) };
        assert_eq!(text.stream, plan.stream);
        assert_ne!(text.capture_ref(), plan.capture_ref(), "the last link leads to the plan");
    }
}
