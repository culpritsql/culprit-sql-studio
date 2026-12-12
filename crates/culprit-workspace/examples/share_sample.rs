//! Writes `fixtures/share.sample.json` for the browser demo: plan comparisons and exports made by the same code the
//! desktop app runs, from plans captured on the demo databases and the demo reports. The demo can't run Rust, so
//! it replays these.
//!
//!     cargo run -p culprit-workspace --example share_sample

use culprit_core::Report;
use culprit_plans::CompareCatalogs;
use culprit_workspace::export::{self, ExportFormat, ExportOptions};
#[path = "support/plan_samples.rs"]
mod plan_samples;
use serde_json::{Value, json};

fn main() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let options = ExportOptions::default();
    let roster = culprit_portable_roster::builtin_roster();
    let plans = culprit_workspace::plan_io::scope(&roster);
    let exported_at = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let samples = plan_samples::samples();
    let bundled = format!("{root}/fixtures/plan-samples.json");
    let mut presented = Vec::with_capacity(samples.len());
    let mut compares = Vec::new();
    for sample in samples {
        let projected = culprit_model::present_json_for_engine(
            &sample,
            roster.require(&sample.plans[0].engine).unwrap(),
            &roster,
            culprit_model::AdviceDisclosure::Granted,
        )
        .unwrap();
        let [pa, pb] = sample.plans;
        let [name_a, name_b] = sample.names;
        let (name_a, name_b) = (name_a.as_str(), name_b.as_str());
        let (a, b) = (&pa, &pb);
        let forward =
            culprit_workspace::plan_io::compare((a, name_a), (b, name_b), CompareCatalogs::default(), &roster).unwrap();
        let backward =
            culprit_workspace::plan_io::compare((b, name_b), (a, name_a), CompareCatalogs::default(), &roster).unwrap();
        let diff = |format| {
            culprit_plans::export::export_diff_in(
                (a, name_a),
                (b, name_b),
                CompareCatalogs::default(),
                format,
                &options,
                &exported_at,
                plans,
            )
            .unwrap()
            .contents
        };
        let plan_markdown = |plan, title| {
            culprit_plans::export::export_plan_in(plan, title, ExportFormat::Markdown, &options, &exported_at, plans)
                .unwrap()
                .contents
        };
        compares.push(json!({
            "product": sample.product,
            "names": [name_a, name_b],
            "a": projected["plans"][0],
            "b": projected["plans"][1],
            "diff": forward,
            "reverse": backward,
            "markdown": diff(ExportFormat::Markdown),
            "html": diff(ExportFormat::Html),
            "plan_markdown": [plan_markdown(a, name_a), plan_markdown(b, name_b)],
        }));
        presented.push(projected);
    }
    std::fs::write(&bundled, serde_json::to_string(&presented).unwrap()).unwrap();
    let mut findings = serde_json::Map::new();
    for file in [
        "mssql-demo.report.json",
        "mssql-demo-staging.report.json",
        "pg-demo.report.json",
        "mysql-demo.report.json",
        "mariadb-demo.report.json",
    ] {
        let report: Report =
            serde_json::from_str(&std::fs::read_to_string(format!("{root}/fixtures/{file}")).unwrap()).unwrap();
        let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        for (i, f) in report.findings.iter().enumerate() {
            let markdown = export::finding_markdown_in(&admitted, f, &options)
                .unwrap_or_else(|error| panic!("Markdown for {file} finding {i} ({}): {error}", f.check));
            let mut entry = json!({ "markdown": markdown });
            if i < 3 {
                entry["html"] = Value::String(
                    export::finding_html_in(&admitted, f, &options)
                        .unwrap_or_else(|error| panic!("HTML for {file} finding {i} ({}): {error}", f.check)),
                );
            }
            findings.insert(format!("{}|{}", report.snapshot.connection, f.id), entry);
        }
    }
    let out = json!({ "compares": compares, "findings": findings });
    let path = format!("{root}/fixtures/share.sample.json");
    std::fs::write(&path, serde_json::to_string(&out).unwrap()).unwrap();
    eprintln!("wrote {path}");
}
