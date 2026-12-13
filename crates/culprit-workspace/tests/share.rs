//! Compare, scenarios, exports, redaction and verification on real plans and reports from the SQL Server, Postgres and
//! MySQL demo databases: every engine gets the same treatment.

use crate::fixture_admission::parse_plan_fixture as parse_plan;
use culprit_portable_roster::engine_ids;
use std::collections::HashSet;

use culprit_core::{Report, VerifyStatus, compare_reports};
use culprit_model::EngineId;
use culprit_plans::{ChangeKind, ScenarioKind};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::export::{self, ExportFormat, ExportNote, ExportOptions};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/plans/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn plan(name: &str) -> Plan {
    parse_plan(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {}", e.message))
}

#[tokio::test]
async fn saved_query_export_keeps_the_plan_bytes_and_requires_its_own_engine() {
    use culprit_core::{PlanHistory, SnapshotDraft as Snapshot};
    use culprit_model::{LocalizedText, workload::PlanHistoryKind};
    use culprit_workspace::{NewConnection, Workspace, reports};
    use std::sync::Arc;

    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(
        home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::POSTGRES]).unwrap()),
    );
    ws.connections()
        .add(NewConnection {
            name: "shop".into(),
            input: "mssql://reader@shop.example.test/shop".into(),
            ..Default::default()
        })
        .unwrap();
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.connection = "shop".into();
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    let query_id = query.id.clone();
    query.plan_history = Some(PlanHistory {
        source: LocalizedText::raw("Saved plan"),
        kind: PlanHistoryKind::Cache,
        note: LocalizedText::raw("Different measurement period"),
        captured_plan_id: Some("retained".into()),
        captured_plan: Some(plan("mssql-seek.sqlplan")),
    });
    let mut foreign_snapshot = snapshot.clone();
    let roster = ws.roster();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
    reports::save(&ws.reports().directory("shop").unwrap(), &report).unwrap();
    let report_id = &report.snapshot.id;
    let options = ExportOptions::default();
    let retained = ws
        .execution()
        .query_plan(
            "shop",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("retained"),
                report_id: Some(report_id),
            },
        )
        .await
        .unwrap()
        .into_plan();
    let title = format!("Plan retained of query {query_id}");
    let expected = crate::fixture_admission::fixture_plan_file(
        &retained,
        &title,
        ExportFormat::Native,
        &options,
        "2026-11-22 12:30 UTC",
    )
    .unwrap();
    let actual = ws
        .export_query_plan(
            "shop",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("retained"),
                report_id: Some(report_id),
            },
            ExportFormat::Native,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(serde_json::to_vec(&actual).unwrap(), serde_json::to_vec(&expected).unwrap());

    foreign_snapshot.id = "20261110T080002Z".into();
    foreign_snapshot.workload.as_mut().unwrap().queries[0].plan_history.as_mut().unwrap().captured_plan =
        Some(plan("pg-index.json"));
    let foreign = culprit_core::analysis::analyze_admitted(foreign_snapshot, &[], roster, owner).unwrap();
    let report_id = &foreign.snapshot.id;
    reports::save(&ws.reports().directory("shop").unwrap(), &foreign).unwrap();
    let Err(mismatch) = ws
        .execution()
        .query_plan(
            "shop",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("retained"),
                report_id: Some(report_id),
            },
        )
        .await
    else {
        panic!("an admitted plan must still belong to the saved route");
    };
    assert_eq!(mismatch.message, culprit_model::t!("collection.invalid_source"));

    let excluded = Workspace::open_in(
        home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap()),
    );
    let refusal = excluded
        .export_query_plan(
            "shop",
            culprit_workspace::QueryPlanRequest {
                query_id: &query_id,
                plan_id: Some("retained"),
                report_id: Some(report_id),
            },
            ExportFormat::Native,
            &options,
        )
        .await
        .unwrap_err();
    assert_eq!(refusal.message, "Can't tell which database engine this is");
    assert_eq!(refusal.hint.as_deref(), Some("postgres"));
}

fn report(name: &str) -> Report {
    let path = format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Seek-vs-scan pairs per engine, captured from the demo databases.
fn pairs() -> Vec<(EngineId, Plan, Plan)> {
    vec![
        (engine_ids::MSSQL, plan("mssql-seek.sqlplan"), plan("mssql-scan.sqlplan")),
        (engine_ids::POSTGRES, plan("pg-index.json"), plan("pg-seqscan.json")),
        (engine_ids::MYSQL, plan("mysql-index.json"), plan("mysql-scan.json")),
    ]
}

#[test]
fn every_engine_gets_a_why_headline_regions_and_scenarios() {
    for (engine, a, b) in pairs() {
        let diff = crate::fixture_admission::fixture_plan_diff(&a, "Fast plan", &b, "Slow plan");
        assert_eq!(a.engine, engine);
        let lead = &diff.headlines[0];
        assert!(lead.starts_with("Slow plan"), "{engine:?}: {lead}");
        assert!(
            diff.changes.iter().any(|c| matches!(
                c.kind,
                ChangeKind::Access | ChangeKind::Operator | ChangeKind::Added | ChangeKind::Removed
            )),
            "{engine:?}: {:#?}",
            diff.changes
        );
        // Regions only hold identical, matched operators, and each node is in at most one.
        let mut seen = HashSet::new();
        for r in &diff.regions {
            assert_eq!(r.a.len(), r.b.len());
            for id in &r.a {
                assert!(seen.insert(*id), "{engine:?}: node {id} in two regions");
                assert!(diff.matches.iter().any(|m| m.a == *id));
            }
        }
        // Swapping the sides flips the verdict wording, not the facts.
        let back = crate::fixture_admission::fixture_plan_diff(&b, "Slow plan", &a, "Fast plan");
        assert!(back.headlines[0].starts_with("Fast plan"), "{engine:?}: {}", back.headlines[0]);
        if diff.changes.iter().any(|c| c.kind == ChangeKind::Access) {
            assert!(
                diff.scenarios.iter().any(|s| s.kind == ScenarioKind::Index) || lead.contains("because"),
                "{engine:?}"
            );
        }
    }
}

#[test]
fn sql_server_explains_the_seek_turning_into_a_scan() {
    let (a, b) = (plan("mssql-seek.sqlplan"), plan("mssql-scan.sqlplan"));
    let diff = crate::fixture_admission::fixture_plan_diff(&a, "Plan 68", &b, "Plan 69");
    assert!(diff.headlines[0].contains("because it scans"), "{:?}", diff.headlines);
    assert!(diff.headlines[0].contains("of its cost) where Plan 68 seeks"), "{:?}", diff.headlines);
    assert!(
        diff.scenarios.iter().any(|s| s.kind == ScenarioKind::Conversion && s.title.starts_with("Plan 69 converts")),
        "{:#?}",
        diff.scenarios
    );
}

#[test]
fn an_actual_plan_against_an_estimated_one_says_so() {
    let (a, b) = (plan("mssql-seek.sqlplan"), plan("mssql-actual.sqlplan"));
    let diff = crate::fixture_admission::fixture_plan_diff(&a, "estimated", &b, "actual");
    assert!(diff.scenarios.iter().any(|s| s.kind == ScenarioKind::PlanKind), "{:#?}", diff.scenarios);
}

/// Literal values that appear in the captured plans, per engine.
fn literals(engine: &EngineId) -> &'static [&'static str] {
    match engine.as_str() {
        "mssql" => &["customer42@example.com", "'shipped'"],
        "postgres" | "mysql" => &["'shipped'", "'returned'"],
        "yugabyte" => &["'pending'", "'2026-10-10'"],
        _ => &[],
    }
}

/// A literal in any of the escapings an export can use.
fn leaks(out: &str, literal: &str) -> bool {
    [literal.to_string(), literal.replace('\'', "&#39;"), literal.replace('\'', "&apos;")]
        .iter()
        .any(|l| out.contains(l))
}

#[test]
fn exports_redact_literals_in_every_format_and_engine() {
    let options = ExportOptions::default();
    for (engine, a, b) in pairs() {
        let raw: String = [&a, &b].iter().filter_map(|p| p.raw.as_deref()).collect();
        let present: Vec<&str> = literals(&engine).iter().copied().filter(|l| leaks(&raw, l)).collect();
        assert!(!present.is_empty(), "{engine:?}: the fixtures should hold a literal to redact");
        let outputs = [
            crate::fixture_admission::fixture_plan_file(
                &a,
                "Plan",
                ExportFormat::Markdown,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_plan_file(
                &a,
                "Plan",
                ExportFormat::Html,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_diff_file(
                (&a, "A"),
                (&b, "B"),
                ExportFormat::Markdown,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_diff_file(
                (&a, "A"),
                (&b, "B"),
                ExportFormat::Html,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_plan_file(
                &b,
                "Plan",
                ExportFormat::Native,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .map(|f| f.contents)
            .unwrap_or_default(),
        ];
        for out in &outputs {
            for literal in &present {
                assert!(!leaks(out, literal), "{engine:?}: {literal} leaked into an export:\n{out}");
            }
        }
        let unredacted = ExportOptions { redact: false, ..ExportOptions::default() };
        let md = crate::fixture_admission::fixture_plan_file(
            &a,
            "Plan",
            ExportFormat::Markdown,
            &unredacted,
            "2026-11-22 12:30 UTC",
        )
        .unwrap()
        .contents;
        assert!(!md.contains("Literal values are redacted"), "{engine:?}");
    }
}

#[test]
fn mysql_tree_keeps_declared_index_descriptions_only_after_masking_the_predicate() {
    let source = plan("mysql-analyze.txt");
    let policy = crate::fixture_admission::admit_plan(&source).policy();
    let raw = source.raw.as_deref().unwrap();
    let masked = culprit_plans::redact::redact_native_in(raw, policy);
    assert!(masked.contains("using ix_orders_status_created"));
    assert!(masked.contains("(reverse)  (cost=26622 rows=217916)"));
    assert!(!masked.contains("shipped"));
    assert_eq!(culprit_plans::redact::redact_native_in(&masked, policy), masked);
    for suffix in ["(reverse) (secret)", "(reverse secret)", "(secret)", "(reverse) secret"] {
        let malformed = raw.replace("(reverse)", suffix);
        let refused = culprit_plans::redact::redact_native_in(&malformed, policy);
        assert!(!refused.contains("secret"), "{suffix}");
        assert!(!refused.contains("ix_orders_status_created"), "{suffix}");
        assert!(refused.contains("Single-row index lookup"));
    }
}

#[test]
fn native_exports_keep_their_format_and_open_again() {
    let options = ExportOptions::default();
    for name in [
        "mssql-scan.sqlplan",
        "mssql-actual.sqlplan",
        "pg-seqscan.json",
        "pg-analyze.txt",
        "pg-subplans.txt",
        "mysql-scan.json",
        "mysql-v2.json",
        "mysql-analyze.txt",
    ] {
        let original = plan(name);
        let file = crate::fixture_admission::fixture_plan_file(
            &original,
            "plan",
            ExportFormat::Native,
            &options,
            "2026-11-22 12:30 UTC",
        )
        .unwrap();
        let reread = parse_plan(&file.contents)
            .unwrap_or_else(|e| panic!("{name}: redacted export doesn't parse: {}", e.message));
        assert_eq!(reread.nodes().len(), original.nodes().len(), "{name}");
        assert!((reread.total_cost - original.total_cost).abs() < 1e-6, "{name}: costs must survive redaction");
    }
}

#[test]
fn sql_server_exports_drop_the_database_name() {
    let a = plan("mssql-seek.sqlplan");
    let raw = a.raw.clone().unwrap();
    assert!(raw.contains("[culprit_demo]"), "fixture names its database");
    let md = crate::fixture_admission::fixture_plan_file(
        &a,
        "Plan",
        ExportFormat::Markdown,
        &ExportOptions::default(),
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    let html = crate::fixture_admission::fixture_plan_file(
        &a,
        "Plan",
        ExportFormat::Html,
        &ExportOptions::default(),
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    assert!(!md.contains("culprit_demo") && !html.contains("culprit_demo"));
}

#[test]
fn html_exports_are_self_contained_and_escaped() {
    let mut a = plan("pg-index.json");
    crate::plan_boundary::edit(&mut a, |plan| {
        plan.statement = Some("SELECT '<script>alert(1)</script>' AS x FROM \"<b>\"".into())
    });
    let options = ExportOptions {
        redact: false,
        notes: vec![ExportNote {
            title: "<img src=x onerror=alert(1)>".into(),
            detail: None,
            fix: None,
            node: Some(0),
        }],
    };
    let html = crate::fixture_admission::fixture_plan_file(
        &a,
        "<Plan & co>",
        ExportFormat::Html,
        &options,
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    assert!(!html.contains("<script"), "scripts are never emitted");
    assert!(!html.contains("<img"), "database and note text is escaped");
    assert!(html.contains("&lt;script&gt;") && html.contains("&lt;Plan &amp; co&gt;"));
    for forbidden in ["http://", "https://", "@import", "url(http", "<link"] {
        assert!(!html.contains(forbidden), "no network requests: {forbidden}");
    }
    assert!(html.contains("<svg class=\"diagram\"") && html.contains("prefers-color-scheme:dark"));
}

#[test]
fn notes_from_insights_appear_in_every_format() {
    let a = plan("mysql-scan.json");
    let options = ExportOptions {
        redact: true,
        notes: vec![ExportNote {
            title: "Full scan of orders".into(),
            detail: Some("Reads every row to return a few.".into()),
            fix: Some("Index orders (status).".into()),
            node: None,
        }],
    };
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let out = crate::fixture_admission::fixture_plan_file(&a, "Plan", format, &options, "2026-11-22 12:30 UTC")
            .unwrap()
            .contents;
        assert!(out.contains("Full scan of orders") && out.contains("Index orders (status)."), "{format:?}");
    }
}

#[test]
fn finding_exports_never_name_the_connection_and_redact_query_text() {
    for (file, engine) in [
        ("mssql-demo.report.json", engine_ids::MSSQL),
        ("pg-demo.report.json", engine_ids::POSTGRES),
        ("mysql-demo.report.json", engine_ids::MYSQL),
    ] {
        // Read the way a saved report is opened now: with today's checks, which the export runs too.
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let owner = roster.require(&engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(report(file).snapshot, &[], &roster, owner).unwrap();
        let admitted = crate::fixture_admission::admit_report(&report);
        let shared_input = culprit_core::redact::redact_snapshot_in(admitted.snapshot()).unwrap();
        let shared = crate::fixture_admission::analyze_fixture(shared_input);
        let masker = culprit_workspace::presentation::mask::IdentityMasker::for_report(&report);
        for finding in &report.findings {
            use culprit_plans::export::{markdown::text, svg::escape};
            use culprit_workspace::presentation::mask::mask_finding_id_for_redaction;

            let checked = shared.findings.iter().find(|f| f.id == finding.id).unwrap_or(finding);
            let public = culprit_core::redact::redact_finding_in(checked, admitted.snapshot()).unwrap();
            let public_id = mask_finding_id_for_redaction(finding, &masker);
            let options = ExportOptions::default();
            let markdown = export::finding_markdown_in(&admitted, finding, &options).unwrap();
            let html = export::finding_html_in(&admitted, finding, &options).unwrap();
            for out in [&markdown, &html] {
                assert!(!out.contains(&report.snapshot.connection), "{file}: {} names the connection", finding.id);
            }

            // The heading must show the complete, published diagnosis in both formats.
            assert!(!public.title.is_empty() && public.title != "…", "{file}: {}", finding.id);
            assert!(markdown.starts_with(&format!("## {}\n", text(&public.title))), "{file}: {}", finding.id);
            assert!(html.contains(&format!("<h1>{}</h1>", escape(&public.title))), "{file}: {}", finding.id);
            for query in public.queries.iter().filter_map(|r| report.snapshot.workload.as_ref()?.query(&r.id)).take(3) {
                let template = culprit_model::sql::redact_sql_for_grammar(query.text.trim(), owner.grammar());
                assert!(markdown.contains(&format!("sql\n{}\n", template.trim_end())), "{file}: {}", finding.id);
                assert!(html.contains(&format!("<pre>{}</pre>", escape(&template))), "{file}: {}", finding.id);
            }

            // Only a subsequent scan that can establish resolution gets a verification command.
            let expected = !public.verify.is_empty() && culprit_core::analysis::gone_after_rescan(&shared, &public);
            assert_eq!(
                markdown.contains(&format!("`culprit verify <connection> {public_id}`")),
                expected,
                "{file}: {}",
                finding.id
            );
            assert_eq!(
                html.contains(&format!("culprit verify &lt;connection&gt; {}</code>", escape(&public_id))),
                expected,
                "{file}: {}",
                finding.id
            );
        }
        let md = culprit_workspace::export::report_markdown_in(
            &crate::fixture_admission::admit_report(&report),
            &ExportOptions::default(),
        )
        .unwrap();
        assert!(md.contains("opportunit"), "{file}");
        let html = culprit_workspace::export::report_html_in(
            &crate::fixture_admission::admit_report(&report),
            &ExportOptions::default(),
        )
        .unwrap();
        assert!(html.starts_with("<!doctype html>"), "{file}");
    }
}

#[test]
fn verification_reads_fixed_still_present_and_new_for_every_engine() {
    for (file, _engine) in [
        ("mssql-demo.report.json", engine_ids::MSSQL),
        ("pg-demo.report.json", engine_ids::POSTGRES),
        ("mysql-demo.report.json", engine_ids::MYSQL),
    ] {
        let before = report(file);
        assert!(before.findings.len() >= 2, "{file}");
        // The next scan, an hour later: running totals compare between two scans, never a scan and itself.
        let mut after = before.clone();
        let at = chrono::DateTime::parse_from_rfc3339(&after.snapshot.taken_at).unwrap() + chrono::Duration::hours(1);
        after.snapshot.taken_at = at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let gone = after.findings.remove(0);
        let assessed = after.assessments.iter_mut().find(|a| a.check == gone.check.as_str()).unwrap();
        assessed.status = culprit_model::check_evidence::CheckStatus::Assessed;
        assessed.reason = None;
        let mut added = after.findings[0].clone();
        added.id = culprit_model::FindingId::parse("missing-index:shop.brand_new(col)").expect("fixture finding ID");
        added.title = "A new finding".into();
        after.findings.push(added);
        let v = compare_reports(&before, &after, &[]);
        let status = |id: &str| v.findings.iter().find(|f| f.id == id).map(|f| f.status);
        assert_eq!(status(&gone.id), Some(VerifyStatus::Fixed), "{file}");
        assert_eq!(status(&after.findings[0].id), Some(VerifyStatus::StillPresent), "{file}");
        assert_eq!(v.new_findings.len(), 1, "{file}");
        assert!(v.summary.contains("fixed") && v.summary.contains("1 new finding"), "{file}: {}", v.summary);
        // A workload finding that is still there explains why a shipped fix can still show.
        if let Some(q) = before.findings.iter().find(|f| !f.queries.is_empty())
            && after.findings.iter().any(|f| f.id == q.id)
        {
            let one = compare_reports(&before, &after, &[q.id.to_string()]);
            assert!(
                one.findings[0].note.as_deref().is_some_and(|n| n.contains("before the change")),
                "{file}: {:?}",
                one.findings[0].note
            );
        }
        let unknown = compare_reports(&before, &after, &["no-such:id".into()]);
        assert_eq!(unknown.findings[0].status, VerifyStatus::Unknown);
        let md = export::verification_markdown(&v, &ExportOptions { redact: false, ..Default::default() });
        assert!(md.contains("✅ Fixed") && md.contains("🆕 New"), "{file}");
        let redacted_md = export::verification_markdown(&v, &ExportOptions::default());
        assert!(redacted_md.contains("✅ Fixed") && redacted_md.contains("🆕 New"), "{file}");
    }
}

// The browser demo replays `fixtures/share.sample.json` instead of running Rust: what it shows of a finding's export is
// what the export makes of the demo report now, every finding of it and nothing else (it said "Rows changed since
// update" long after the metric became "Changes since update"). Regenerate it with
// `cargo run -p culprit-workspace --example share_sample`.
#[test]
fn the_browser_demos_finding_exports_are_the_exports_of_the_demo_reports() {
    let path = format!("{}/../../fixtures/share.sample.json", env!("CARGO_MANIFEST_DIR"));
    let sample: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let saved = sample["findings"].as_object().expect("findings");
    let options = ExportOptions::default();
    // An export is stamped with the minute it was made: the rest of it is what has to match.
    let unstamped = |md: &str| match md.find("Exported from Culprit on ") {
        Some(at) => {
            let rest = &md[at..];
            format!("{}{}", &md[..at], rest.find(" UTC").map_or(rest, |end| &rest[end..]))
        }
        None => md.to_string(),
    };
    let mut expected = HashSet::new();
    for file in [
        "mssql-demo.report.json",
        "mssql-demo-staging.report.json",
        "pg-demo.report.json",
        "mysql-demo.report.json",
        "mariadb-demo.report.json",
    ] {
        let r = report(file);
        for f in &r.findings {
            let key = format!("{}|{}", r.snapshot.connection, f.id);
            let entry = saved.get(&key).unwrap_or_else(|| panic!("{key} is missing: regenerate the share sample"));
            let markdown = unstamped(
                &culprit_workspace::export::finding_markdown_in(
                    &crate::fixture_admission::admit_report(&r),
                    f,
                    &options,
                )
                .unwrap(),
            );
            let saved = entry["markdown"].as_str().map(unstamped);
            assert_eq!(saved.as_deref(), Some(markdown.as_str()), "{key}: regenerate the share sample");
            expected.insert(key);
        }
    }
    let stale: Vec<&String> = saved.keys().filter(|k| !expected.contains(*k)).collect();
    assert!(stale.is_empty(), "findings the demo reports no longer have: {stale:?}");
}

fn collect_catalog_message_ids(message: &culprit_model::i18n::Message, out: &mut Vec<String>) {
    use culprit_model::i18n::{Message, MessageValue, borrow_catalog_key, catalog_key_text};
    match message {
        Message::Text { .. } => {}
        Message::Catalog { key, arguments } => {
            out.push(catalog_key_text(borrow_catalog_key(key)).to_owned());
            for value in arguments.values() {
                if let MessageValue::Message(nested) = value {
                    collect_catalog_message_ids(nested, out);
                }
            }
        }
        Message::Sequence { messages, .. } => {
            for item in messages {
                collect_catalog_message_ids(item, out);
            }
        }
    }
}

fn message_ids(message: &culprit_model::i18n::Message) -> Vec<String> {
    let mut ids = Vec::new();
    collect_catalog_message_ids(message, &mut ids);
    ids
}

fn sentence_count(text: &str) -> usize {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let bytes = trimmed.as_bytes();
    let mut count = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        // The redactor's standalone literal placeholder is not a sentence boundary.
        let question = b == b'?' && idx > 0 && !bytes[idx - 1].is_ascii_whitespace();
        if (matches!(b, b'.' | b'!') || question) && bytes.get(idx + 1).is_none_or(u8::is_ascii_whitespace) {
            count += 1;
        }
    }
    count.max(1)
}

#[test]
fn demo_findings_redacted_recorded_messages_match_granted_sentences_and_ids() {
    let roster = culprit_portable_roster::builtin_roster();
    let demos = [
        ("mysql-demo.json", include_str!("../../../fixtures/mysql-demo.json")),
        ("postgres-demo.json", include_str!("../../../fixtures/postgres-demo.json")),
        ("mssql-demo.json", include_str!("../../../fixtures/mssql-demo.json")),
        ("sqlite-demo.json", include_str!("../../../fixtures/sqlite-demo.json")),
        ("clickhouse-demo.json", include_str!("../../../fixtures/clickhouse-demo.json")),
        ("yugabyte-demo.json", include_str!("../../../fixtures/yugabyte-demo.json")),
    ];

    let mut saw_mysql_failing_query = false;
    // The enriched demo report carries the captured lock timeout. The bare MySQL
    // snapshot does not contain this evidence, so it cannot produce that diagnosis.
    let snapshots = demos
        .into_iter()
        .map(|(name, raw)| (name, serde_json::from_str::<culprit_core::SnapshotDraft>(raw).unwrap()))
        .chain([("mysql-demo.report.json", report("mysql-demo.report.json").snapshot)]);
    for (fixture_name, snapshot) in snapshots {
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let resolved = culprit_core::ResolvedSnapshot::resolve(&report.snapshot, &roster).unwrap();

        for finding in &report.findings {
            let redacted = culprit_core::redact::redact_finding_in(finding, &resolved).unwrap();

            if let Some(granted_summary) = &finding.facts.base.messages.summary {
                assert_eq!(
                    granted_summary.render(),
                    finding.summary,
                    "{fixture_name} {}: recorded summary must match granted summary text",
                    finding.id
                );
                let redacted_summary = redacted.facts.base.messages.summary.as_ref().unwrap_or_else(|| {
                    panic!("{fixture_name} {}: redacted finding lost recorded summary message", finding.id)
                });
                assert_eq!(
                    redacted_summary.render(),
                    redacted.summary,
                    "{fixture_name} {}: redacted recorded summary must match redacted summary text",
                    finding.id
                );
                assert_eq!(
                    message_ids(redacted_summary),
                    message_ids(granted_summary),
                    "{fixture_name} {}: redacted summary message ids must match granted message ids",
                    finding.id
                );
                assert_eq!(
                    sentence_count(&redacted.summary),
                    sentence_count(&finding.summary),
                    "{fixture_name} {}: redacted summary sentence count must match granted summary\ngranted:  {}\nredacted: {}",
                    finding.id,
                    finding.summary,
                    redacted.summary
                );

                if fixture_name == "mysql-demo.report.json" && finding.check.as_str() == "failing-query" {
                    saw_mysql_failing_query = true;
                    assert!(finding.summary.contains("1205 lock wait timeout"));
                    assert_eq!(redacted.title, "An update of orders fails 28% of the time ([redacted])");
                    assert_eq!(sentence_count(&redacted.summary), 4);
                    let ids = message_ids(redacted_summary);
                    assert!(
                        ids.starts_with(&[
                            "refine.presentation.cost_of_the_statements".to_owned(),
                            "support.cost.time_over".to_owned(),
                        ]),
                        "mysql failing-query recorded summary must lead with refine's cost message: {ids:?}"
                    );
                    assert!(
                        redacted.summary.starts_with("The associated statements used "),
                        "mysql failing-query redacted summary lost refine's cost lead: {}",
                        redacted.summary
                    );
                    assert!(
                        redacted.summary.contains("[redacted]"),
                        "mysql failing-query redacted summary must mask engine error: {}",
                        redacted.summary
                    );
                    assert!(
                        !redacted.summary.contains("1205 lock wait timeout"),
                        "mysql failing-query redacted summary leaked engine error: {}",
                        redacted.summary
                    );
                }
            }

            if let Some(granted_title) = &finding.facts.base.messages.title {
                assert_eq!(
                    granted_title.render(),
                    finding.title,
                    "{fixture_name} {}: recorded title must match granted title text",
                    finding.id
                );
                let redacted_title = redacted.facts.base.messages.title.as_ref().unwrap_or_else(|| {
                    panic!("{fixture_name} {}: redacted finding lost recorded title message", finding.id)
                });
                assert_eq!(
                    redacted_title.render(),
                    redacted.title,
                    "{fixture_name} {}: redacted recorded title must match redacted title text",
                    finding.id
                );
                assert_eq!(
                    message_ids(redacted_title),
                    message_ids(granted_title),
                    "{fixture_name} {}: redacted title message ids must match granted message ids",
                    finding.id
                );
            }
        }
    }

    assert!(
        saw_mysql_failing_query,
        "expected the enriched MySQL snapshot to emit a failing-query finding with recorded summary"
    );
}

#[test]
fn workspace_finding_export_notes_quote_and_escape_hostile_plan_names_across_all_six_engines() {
    use culprit_model::{
        PlanNodeNames, PlanRelationName, SqlIdent,
        plan::{
            NodeKind, PlanKind, PlanNode, PortablePlan,
            facts::{PlanFacts, PlanNodeFacts},
        },
    };

    let roster = culprit_portable_roster::builtin_roster();
    let base_report = report("pg-demo.report.json");
    let base_finding = base_report.findings[0].clone();
    let base_query = base_report.snapshot.workload.as_ref().unwrap().queries[0].clone();
    let fmt_hostile = r#"bad|<img&`x](y"#;
    let hostile_rel = "orders WHERE x = 'CANARY_REL'";

    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let grammar = policy.grammar();
        let op = policy.plan.plan_operators[0];

        for rel_raw in [hostile_rel, fmt_hostile] {
            let plan = Plan::from_parts(
                PortablePlan {
                    engine: id.clone(),
                    kind: PlanKind::Estimated,
                    statement: Some("SELECT 1".into()),
                    total_cost: 10.0,
                    root: PlanNode {
                        id: 1,
                        names: PlanNodeNames {
                            relation: Some(PlanRelationName {
                                catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
                                schema: Some(SqlIdent::new("CANARY_SCHEMA'").unwrap()),
                                relation: SqlIdent::new(rel_raw).unwrap(),
                            }),
                            index: Some(SqlIdent::new("ix; CANARY_IDX").unwrap()),
                            alias: None,
                            partition_parent: None,
                        },
                        op: op.into(),
                        kind: NodeKind::Scan,
                        detail: None,
                        object: Some(rel_raw.into()),
                        index: Some("ix; CANARY_IDX".into()),
                        seek_predicate: None,
                        predicate: Some("status = '?'".into()),
                        est_rows: 100.0,
                        est_executions: 1.0,
                        act_rows: None,
                        act_executions: None,
                        rows_read: None,
                        table_rows: None,
                        subtree_cost: 10.0,
                        self_cost: 10.0,
                        act_time_ms: None,
                        runtime: None,
                        warnings: vec![],
                        props: Default::default(),
                        facts: PlanNodeFacts::default(),
                        children: vec![],
                    },
                    warnings: vec![],
                    index_hints: vec![],
                    props: Default::default(),
                    facts: PlanFacts::default(),
                    raw: None,
                    insights: None,
                    view: None,
                },
                None,
            )
            .unwrap();

            let mut r = base_report.clone();
            r.snapshot.server.engine = id.clone();
            if let Some(identity) = &mut r.snapshot.identity {
                identity.engine = id.clone();
            }
            r.snapshot.server.product = owner.spec().label().to_owned();
            r.snapshot.tables.clear();
            r.snapshot.indexes.clear();
            r.snapshot.resources.clear();
            r.snapshot.waits.clear();
            r.snapshot.observations.clear();
            r.snapshot.pressure = None;
            r.snapshot.options = None;
            r.snapshot.plan_cache = None;
            r.snapshot.tuning = None;
            r.snapshot.suspect_pages = None;
            r.snapshot.escalations_before = None;
            r.snapshot.compilations_before = None;
            r.snapshot.contention_before = None;
            r.snapshot.redaction_stamps = None;
            r.assessments.clear();
            let mut query = base_query.clone();
            query.id = "q-hostile".into();
            query.text = "SELECT 1".into();
            query.plan = Some(plan);
            query.plan_history = None;
            query.waits.clear();
            if let Some(w) = r.snapshot.workload.as_mut() {
                w.queries = vec![query];
            }

            let mut finding = base_finding.clone();
            finding.queries =
                vec![culprit_model::finding::QueryRef { id: "q-hostile".into(), note: None, plan_node: Some(1) }];
            r.findings = vec![finding.clone()];
            let resolved = crate::fixture_admission::admit_report(&r);
            let options = ExportOptions {
                redact: true,
                notes: vec![ExportNote {
                    title: "Check hostile node".into(),
                    detail: Some("Hostile step note".into()),
                    fix: Some("Fix note".into()),
                    node: Some(1),
                }],
            };

            let q_rel = grammar.quote_strict(rel_raw).unwrap();
            let md = export::finding_markdown_in(&resolved, &finding, &options).unwrap();
            let md_q_rel = culprit_plans::export::markdown::text(&q_rel);
            assert!(
                md.contains(&md_q_rel),
                "{id:?} workspace finding markdown notes must quote with engine grammar ({md_q_rel:?}):\n{md}"
            );
            assert!(
                !md.replace(&md_q_rel, "").contains(rel_raw),
                "{id:?} workspace finding markdown leaked unquoted {rel_raw:?}:\n{md}"
            );
            if rel_raw == fmt_hostile {
                assert!(!md.contains("<img"), "{id:?} workspace markdown leaked raw `<img`:\n{md}");
                assert!(
                    !md.replace("\\](", "").contains("]("),
                    "{id:?} workspace markdown leaked unescaped `](`:\n{md}"
                );
            }

            let html = export::finding_html_in(&resolved, &finding, &options).unwrap();
            let html_q_rel = culprit_plans::export::svg::escape(&q_rel);
            assert!(
                html.contains(&html_q_rel),
                "{id:?} workspace finding html notes must quote with engine grammar ({html_q_rel:?}):\n{html}"
            );
            let html_stripped = html.replace(&html_q_rel, "");
            assert!(
                !html_stripped.contains(&culprit_plans::export::svg::escape(rel_raw)),
                "{id:?} workspace finding html leaked unquoted {rel_raw:?}:\n{html}"
            );
            if rel_raw == fmt_hostile {
                assert!(!html.contains("<img"), "{id:?} workspace html leaked raw `<img`:\n{html}");
            }
        }
    }
}

#[test]
fn workspace_finding_markdown_step_escapes_table_name_not_structural_bold() {
    use culprit_model::{
        PlanNodeNames, PlanRelationName, SqlIdent,
        plan::{
            NodeKind, PlanKind, PlanNode, PortablePlan,
            facts::{PlanFacts, PlanNodeFacts},
        },
    };

    let base_report = report("pg-demo.report.json");
    let base_finding = base_report.findings[0].clone();
    let base_query = base_report.snapshot.workload.as_ref().unwrap().queries[0].clone();
    let pg = engine_ids::POSTGRES;

    for (rel_raw, expected_step_line) in [
        ("order_items", "Plan: the step to look at is **Seq Scan on order\\_items**."),
        (r#"a*`[b]<c|d\e"#, r#"Plan: the step to look at is **Seq Scan on "a\*\`\[b\]&lt;c\|d\\e"**."#),
    ] {
        let plan = Plan::from_parts(
            PortablePlan {
                engine: pg.clone(),
                kind: PlanKind::Estimated,
                statement: Some("SELECT 1".into()),
                total_cost: 0.0,
                root: PlanNode {
                    id: 1,
                    names: PlanNodeNames {
                        relation: Some(PlanRelationName {
                            catalog: None,
                            schema: Some(SqlIdent::new("public").unwrap()),
                            relation: SqlIdent::new(rel_raw).unwrap(),
                        }),
                        index: None,
                        alias: None,
                        partition_parent: None,
                    },
                    op: "Seq Scan".into(),
                    kind: NodeKind::Scan,
                    detail: None,
                    object: Some(rel_raw.into()),
                    index: None,
                    seek_predicate: None,
                    predicate: None,
                    est_rows: 1.0,
                    est_executions: 1.0,
                    act_rows: None,
                    act_executions: None,
                    rows_read: None,
                    table_rows: None,
                    subtree_cost: 0.0,
                    self_cost: 0.0,
                    act_time_ms: None,
                    runtime: None,
                    warnings: vec![],
                    props: Default::default(),
                    facts: PlanNodeFacts::default(),
                    children: vec![],
                },
                warnings: vec![],
                index_hints: vec![],
                props: Default::default(),
                facts: PlanFacts { estimated_cost_unavailable: true, ..Default::default() },
                raw: None,
                insights: None,
                view: None,
            },
            None,
        )
        .unwrap();

        let mut r = base_report.clone();
        r.snapshot.tables.clear();
        r.snapshot.indexes.clear();
        r.snapshot.resources.clear();
        r.snapshot.waits.clear();
        r.snapshot.observations.clear();
        r.snapshot.pressure = None;
        r.snapshot.options = None;
        r.snapshot.plan_cache = None;
        r.snapshot.tuning = None;
        r.snapshot.suspect_pages = None;
        r.snapshot.escalations_before = None;
        r.snapshot.compilations_before = None;
        r.snapshot.contention_before = None;
        r.snapshot.redaction_stamps = None;
        r.assessments.clear();
        let mut query = base_query.clone();
        query.id = "q-step".into();
        query.text = "SELECT 1".into();
        query.plan = Some(plan);
        query.plan_history = None;
        query.waits.clear();
        if let Some(w) = r.snapshot.workload.as_mut() {
            w.queries = vec![query];
        }
        let mut finding = base_finding.clone();
        finding.queries =
            vec![culprit_model::finding::QueryRef { id: "q-step".into(), note: None, plan_node: Some(1) }];
        r.findings = vec![finding.clone()];

        let resolved = crate::fixture_admission::admit_report(&r);
        let md = export::finding_markdown_in(&resolved, &finding, &ExportOptions::default()).unwrap();
        assert!(
            md.lines().any(|line| line == expected_step_line),
            "expected exact bold step line {expected_step_line:?} for {rel_raw:?} in:\n{md}"
        );
    }
}
