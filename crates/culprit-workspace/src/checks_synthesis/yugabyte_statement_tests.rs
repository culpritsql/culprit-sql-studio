//! From the answers of one YugabyteDB node over the wire to the published report. No capture is built by hand, because a
//! read that didn't say which node it asked looked complete and never became a report.
use super::*;
use crate::TelemetryRequest;
use culprit_model::{Severity, derived_diagnosis::DerivedOutputCoverage, finding::Actionability};
use culprit_pgwire::scripted_server::{Product, Reply, Server};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeRecordIdentity, SourceShutdown,
    connection::ConnectionSpec,
};
use culprit_yugabyte_knowledge::{paged_capture::PLAN_CACHE, statements};
use std::sync::Mutex;

/// What the node says when it's asked at this time. It has one statement, and the plan that this one used last.
#[derive(Clone, Copy)]
struct Node {
    clock: &'static str,
    calls: u64,
    busy_ms: f64,
    plan: &'static str,
}

/// As the node names itself to a login.
const VERSION: &str = "15.2-YB-2025.2.0.0-b0";
const READS_THE_WHOLE_TABLE: &str = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"invoice_lines","Schema":"public",
    "Alias":"invoice_lines","Startup Cost":0.0,"Total Cost":5000.0,"Plan Rows":10,"Plan Width":8,
    "Storage Filter":"(invoice_id = 7)"}}]"#;
const USES_AN_INDEX: &str = r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"invoice_lines","Schema":"public",
    "Alias":"invoice_lines","Index Name":"ix_invoice_lines_invoice","Startup Cost":0.0,"Total Cost":5.0,"Plan Rows":10,
    "Plan Width":8,"Index Cond":"(invoice_id = 7)"}}]"#;

fn row(fields: &[(&'static str, &str)]) -> Reply {
    rows([fields.iter().map(|(name, value)| (*name, Some(*value))).collect()])
}

fn rows<'a>(rows: impl IntoIterator<Item = Vec<(&'static str, Option<&'a str>)>>) -> Reply {
    let mut names = Vec::new();
    let values = |row: Vec<(&'static str, Option<&'a str>)>| {
        names = row.iter().map(|(name, _)| *name).collect();
        row.into_iter().map(|(_, value)| value.map(str::to_owned)).collect()
    };
    let values = rows.into_iter().map(values).collect();
    Reply::Rows(names, values)
}

/// `invoice_lines` with the index of its primary key. The key is hashed, as YugabyteDB does it if nobody says otherwise.
fn table() -> Reply {
    let named = [("native_id", "100"), ("schema_name", "public"), ("name", "invoice_lines"), ("kind", "r")];
    let more =
        [("persistence", "p"), ("has_pk", "t"), ("owner_oid", "10"), ("row_estimate", "50000"), ("all_rows", "1")];
    let known = named.into_iter().chain(more).map(|(name, value)| (name, Some(value)));
    rows([known.chain([("partition_of", None)]).collect()])
}

fn columns() -> Reply {
    let column = |(ordinal, name): (usize, &str)| {
        let id = format!("100:{ordinal}");
        let values = format!(
            r#"{{"schema_name":"public","table_name":"invoice_lines","column_name":"{name}","relation_oid":"100",
                "ordinal":"{ordinal}","type_oid":"20","type_modifier":"-1","data_type":"bigint","nullable":false}}"#
        );
        let has_definition = Some("f".to_owned());
        vec![Some(id), Some(values), None, has_definition]
    };
    let names = vec!["native_id", "native_values", "definition", "has_definition"];
    Reply::Rows(
        names,
        ["id", "invoice_id", "line_total"].into_iter().enumerate().map(|(at, name)| column((at + 1, name))).collect(),
    )
}

fn index(
    id: &'static str,
    name: &'static str,
    primary: &'static str,
    column: &'static str,
    total: &'static str,
) -> Vec<(&'static str, Option<&'static str>)> {
    let named = [("native_id", id), ("schema_name", "public"), ("name", name), ("table_name", "invoice_lines")];
    let state = [("primary", primary), ("unique", primary), ("ready", "t"), ("valid", "t"), ("access_method", "lsm")];
    let key = [("key_numbers", column), ("key_count", "1"), ("attribute_count", "1"), ("options", "4")];
    let types = [
        ("relation_oid", "100"),
        ("native_opclasses", "9942"),
        ("native_collations", "0"),
        ("key_opclasses", ""),
        ("idx_scan", "3"),
        ("counted_since", "2020-01-01T05:00:00.000000Z"),
        ("all_rows", total),
    ];
    let known = named.into_iter().chain(state).chain(key).chain(types).map(|(name, value)| (name, Some(value)));
    let unknown =
        ["partition_of", "expression_md5", "predicate_md5", "build", "missing_parts"].map(|name| (name, None));
    known.chain(unknown).collect()
}

impl Node {
    fn answer(self, sql: &str) -> Reply {
        let version = format!("PostgreSQL {VERSION}");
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
                ("version", &version),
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
                let columns = columns.chain(["query", "toplevel"]).map(|name| vec![Some(name.to_owned())]);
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
            sql if sql.contains("AS row_estimate") => table(),
            // The foreign key read also joins pg_attribute. This schema has no foreign keys.
            sql if sql.contains("c.contype='f'") => Reply::Empty,
            sql if sql.contains("AS native_values") && sql.contains("'column_name'") => columns(),
            sql if sql.contains("AS key_opclasses") => {
                let has_index = self.plan == USES_AN_INDEX;
                let total = if has_index { "2" } else { "1" };
                let own = index("101", "invoice_lines_pkey", "t", "1", total);
                let used = has_index.then(|| index("102", "ix_invoice_lines_invoice", "f", "2", total));
                rows([own].into_iter().chain(used))
            }
            _ => Reply::Empty,
        }
    }
}

/// The report of the last of these reads.
async fn report(reads: &[(SnapshotDataset, Node)]) -> DerivedDiagnosis {
    let now = Arc::new(Mutex::new(reads[0].1));
    let asked = now.clone();
    let product = Product { version: VERSION, in_front: None };
    let server = Server::start_as(product, move |sql, _| asked.lock().unwrap().answer(sql)).await;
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

/// The node keeps the plans of its statements. Whether an index is missing is known only with the list of its indexes, and
/// only if that says which of their columns are hashed.
#[tokio::test]
async fn a_heavy_statement_is_judged_by_the_plan_that_its_node_used_last() {
    let counters = SnapshotDataset::StatementCounters;
    for (plan, is_reported) in [(READS_THE_WHOLE_TABLE, true), (USES_AN_INDEX, false)] {
        let node = |clock, calls, busy_ms| Node { plan, ..at(clock, calls, busy_ms) };
        let reads = [
            (SnapshotDataset::Tables, node("11:05", 1, 10.0)),
            (SnapshotDataset::Columns, node("11:06", 1, 10.0)),
            (SnapshotDataset::Indexes, node("11:07", 1, 10.0)),
            (SnapshotDataset::ForeignKeys, node("11:08", 1, 10.0)),
            (SnapshotDataset::StatementDefinitions, node("11:15", 1, 10.0)),
            (SnapshotDataset::RetainedPlans, node("11:20", 1, 10.0)),
            (counters, node("11:45", 24, 750.0)),
            (counters, node("12:00", 424, 800_750.0)),
        ];
        let report = report(&reads).await;
        assert!(!report.description.context_issues.contains(&DerivedContextIssue::PartialCatalog));
        let checked = &report.description.finding_evaluations;
        let found = report.findings.iter().find(|row| row.finding.check == "filtered-scan");
        assert_eq!(found.is_some(), is_reported, "{:?} {checked:#?}", report.findings);
        let Some(found) = found else { continue };
        let definition = |input: &DiagnosticEvidenceRef| match &input.native_key {
            NativeRecordIdentity::ObjectDefinition { source, .. } => Some(source.clone()),
            _ => None,
        };
        let definitions: Vec<_> = found.inputs.iter().filter_map(definition).collect();
        assert_eq!(definitions, [statements::SOURCE, PLAN_CACHE], "its links lead to the SQL and to the plan");
    }
}
