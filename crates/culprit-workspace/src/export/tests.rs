use culprit_model::plan::export::ExportOptions;
fn shared_report(report: &Report) -> culprit_core::analysis::DigestView<'_> {
    crate::reporting::digest_view(&crate::fixture_admission::admit_report(report)).unwrap()
}

fn shareable(report: &Report, finding: &Finding) -> Finding {
    let snapshot = crate::fixture_admission::admit_snapshot(&report.snapshot);
    let options = ExportOptions::default();
    let export = ReportExport::new(report, snapshot, &options).unwrap();
    export.finding(finding).unwrap().into_owned()
}

fn finding_detail(report: &Report, finding: &Finding) -> culprit_model::reports::digest::DigestDetail {
    finding_detail_in(&crate::fixture_admission::admit_report(report), finding).unwrap()
}

fn finding_detail_shared(report: &Report, finding: &Finding) -> culprit_model::reports::digest::DigestDetail {
    finding_detail_shared_in(
        &shared_report(report),
        finding.id.as_str(),
        &crate::fixture_admission::admit_snapshot(&report.snapshot),
    )
    .unwrap()
}

use super::*;
use culprit_portable_roster::engine_ids;

#[test]
fn report_labels_use_the_same_product_identity_as_the_model() {
    let mut report: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
    report.snapshot.server.product = "PostgreSQL test build with mariadb migration helpers".into();
    assert_eq!(report_label(&report), "PostgreSQL");
    let mariadb: culprit_core::Report =
        serde_json::from_str(include_str!("../../../../fixtures/mariadb-demo.report.json")).unwrap();
    assert_eq!(mariadb.snapshot.server.engine, engine_ids::MYSQL);
    assert_eq!(report_label(&mariadb), "MariaDB");
}

#[cfg(feature = "yugabyte")]
#[test]
fn retained_native_exports_preserve_missing_costs_and_row_estimates() {
    let mut plan = crate::fixture_admission::parse_native_plan_fixture(
        include_str!("../../../engines/yugabyte/provider/tests/data/qpm.json"),
        culprit_portable_roster::engine_ids::YUGABYTE,
    )
    .unwrap();
    let policy = crate::fixture_admission::admit_plan(&plan).policy();
    culprit_core::analysis::present_retained_plan_in(&mut plan, "Independent native plan-cache period", policy)
        .unwrap();
    let options = ExportOptions::default();
    let markdown = crate::fixture_admission::fixture_plan_file(
        &plan,
        "Retained plan",
        culprit_model::plan::export::ExportFormat::Markdown,
        &options,
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    let html = crate::fixture_admission::fixture_plan_file(
        &plan,
        "Retained plan",
        culprit_model::plan::export::ExportFormat::Html,
        &options,
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    assert!(markdown.contains("estimated cost unavailable") && markdown.contains("| unavailable |"));
    assert!(
        html.contains("Row estimate unavailable") && html.contains("unavailable</div><div class=\"l\">estimated cost")
    );
    assert!(!html.contains("0 rows") && !html.contains("0.000"));
    assert!(
        crate::fixture_admission::fixture_diff_file(
            (&plan, "A"),
            (&plan, "B"),
            culprit_model::plan::export::ExportFormat::Markdown,
            &options,
            "2026-11-22 12:30 UTC"
        )
        .unwrap()
        .contents
        .contains("| Estimated cost | unavailable | unavailable |")
    );
    assert!(
        !crate::fixture_admission::fixture_diff_file(
            (&plan, "A"),
            (&plan, "B"),
            culprit_model::plan::export::ExportFormat::Html,
            &options,
            "2026-11-22 12:30 UTC"
        )
        .unwrap()
        .contents
        .contains("0.000")
    );
}

/// The demo's report with its first query finding saying which values a plan was compiled for, as the
/// parameter-sensitivity check does.
fn report_quoting_values() -> (Report, culprit_model::FindingId) {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut report =
        culprit_core::analysis::analyze_admitted(serde_json::from_str(&text).expect("snapshot"), &[], &roster, owner)
            .unwrap();
    let f = report.findings.iter_mut().find(|f| !f.queries.is_empty()).expect("a query finding");
    f.summary = format!(
        "{} It was compiled for `@p0 = N'9b9143e3-90c5-f111-bf5b-000d3aacaa10', @p1 = N'secret-ish'`.",
        f.summary
    );
    let id = f.id.clone();
    (report, id)
}

#[test]
fn shared_server_banners_retain_only_owner_labels_and_numeric_versions() {
    let (mut report, id) = report_quoting_values();
    let server = &mut report.snapshot.server;
    server.product = "SQL Server privatebanner".into();
    server.version = "16.0.4295.3-privatebanner".into();
    server.edition = Some("Developer Edition privatebanner".into());
    server.cloud = Some("privatebanner".into());
    server.platform = None;
    let admitted = crate::fixture_admission::admit_report(&report);
    let public = crate::presentation::disclosure::report(&admitted).unwrap();
    let server = &public.snapshot.server;
    assert_eq!(server.product, "SQL Server");
    assert_eq!(server.version, "16.0.4295.3");
    assert_eq!(server.edition, None);
    assert_eq!(server.cloud, None);
    let finding = report.findings.iter().find(|f| f.id == id).unwrap();
    for redact in [true, false] {
        let options = ExportOptions { redact, ..Default::default() };
        for page in [
            finding_html_in(&admitted, finding, &options).unwrap(),
            finding_markdown_in(&admitted, finding, &options).unwrap(),
            report_html_in(&admitted, &options).unwrap(),
            report_markdown_in(&admitted, &options).unwrap(),
        ] {
            assert_eq!(page.contains("privatebanner"), !redact);
            assert!(page.contains("SQL Server"));
        }
    }
}

#[test]
fn shared_server_labels_preserve_native_edition_and_derive_cloud_from_platform() {
    let (mut report, _) = report_quoting_values();
    let server = &mut report.snapshot.server;
    server.product = "Azure SQL Managed Instance".into();
    server.edition = Some("Developer Edition (64-bit)".into());
    server.cloud = Some("privatebanner".into());
    server.platform = Some(culprit_model::Platform::AzureSqlManagedInstance);
    let admitted = crate::fixture_admission::admit_report(&report);
    let public = crate::presentation::disclosure::report(&admitted).unwrap();
    let server = &public.snapshot.server;
    assert_eq!(server.product, "Azure SQL Managed Instance");
    assert_eq!(server.cloud.as_deref(), Some("Azure SQL Managed Instance"));
    assert_eq!(server.edition.as_deref(), Some("Developer Edition (64-bit)"));
}

#[test]
fn masked_exports_identify_each_finding_without_disclosing_the_original_subject() {
    let (mut report, _) = report_quoting_values();
    let mut first = report.findings.iter().find(|f| f.check == "missing-index").unwrap().clone();
    let mut second = first.clone();
    first.id = culprit_model::FindingId::new(&first.check, "tenant_secret_501.orders").unwrap();
    second.id = culprit_model::FindingId::new(&second.check, "tenant_secret_501.items").unwrap();
    report.findings = vec![first, second];
    let admitted = crate::fixture_admission::admit_report(&report);
    let selection = crate::ReportSelection::new(&report);
    assert_eq!(selection.finding_index_as_published("missing-index:[redacted]"), None);
    for (index, finding) in report.findings.iter().enumerate() {
        let public = format!("missing-index:[redacted]-{}", index + 1);
        assert_eq!(selection.finding_index_as_published(&public), Some(index));
        assert_eq!(selection.finding_index_as_published(finding.id.as_str()), None);
        for render in [finding_html_in, finding_markdown_in] {
            let masked = render(&admitted, finding, &ExportOptions { redact: true, ..Default::default() }).unwrap();
            assert!(masked.contains(&public));
            assert!(!masked.contains("tenant_secret_501"));
            let raw = render(&admitted, finding, &ExportOptions { redact: false, ..Default::default() }).unwrap();
            assert!(raw.contains(finding.id.as_str()));
        }
    }
}

#[test]
fn redacted_exports_and_digest_details_drop_values_quoted_in_prose() {
    let (report, id) = report_quoting_values();
    let finding = report.findings.iter().find(|f| f.id == id).expect("finding");
    let markdown = crate::export::finding_markdown_in(
        &crate::fixture_admission::admit_report(&report),
        finding,
        &ExportOptions { redact: true, ..Default::default() },
    )
    .unwrap();
    let html = crate::export::finding_html_in(
        &crate::fixture_admission::admit_report(&report),
        finding,
        &ExportOptions { redact: true, ..Default::default() },
    )
    .unwrap();
    let detail = serde_json::to_string(&finding_detail(&report, finding)).expect("json");
    for out in [&markdown, &html, &detail] {
        assert!(!out.contains("9b9143e3") && !out.contains("secret-ish"), "{out}");
    }
    // A typed summary is rendered from its masked arguments. Untrusted replacements cannot add prose.
    assert!(!markdown.contains("It was compiled for"), "{markdown}");
    // Asked for the raw text, an export keeps it.
    let raw = crate::export::finding_markdown_in(
        &crate::fixture_admission::admit_report(&report),
        finding,
        &ExportOptions { redact: false, ..Default::default() },
    )
    .unwrap();
    assert!(raw.contains("9b9143e3"));
    // The detail carries the query with its statement, and where its plan spends.
    let detail = finding_detail(&report, finding);
    assert!(!detail.queries.is_empty() && !detail.queries[0].sql.is_empty());
    assert!(detail.queries[0].stats.contains("of database time"));
}

#[test]
fn shared_fixes_keep_generated_sql_constants_and_mask_plugin_values() {
    let report: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let finding = report.findings.iter().find(|f| f.id == "failing-query:246").unwrap();
    let shared = shared_report(&report);
    let checked = shared.findings().iter().find(|f| f.id == finding.id).unwrap();
    let expected = checked.fix.as_ref().unwrap().sql.as_ref().unwrap();
    let text = crate::fixture_admission::granted_suggested(&shared.snapshot().server.engine, Some(expected)).unwrap();
    assert!(text.contains("severity >= 11") && text.contains("SELECT 1"));
    let exported = shareable(&report, finding);
    assert_eq!(exported.fix.as_ref().unwrap().sql.as_ref(), Some(expected));
    assert_eq!(finding_detail(&report, finding).fix.unwrap().sql.as_ref(), Some(expected));
    assert_eq!(finding_detail_shared(&report, checked).fix.unwrap().sql.as_ref(), Some(expected));
    assert!(
        crate::export::finding_markdown_in(
            &crate::fixture_admission::admit_report(&report),
            finding,
            &ExportOptions::default()
        )
        .unwrap()
        .contains("severity >= 11")
    );

    let mut plugin = finding.clone();
    plugin.check = culprit_model::CheckId::parse("external-check").expect("fixture check ID");
    plugin.id = culprit_model::FindingId::new(&plugin.check, "orders").expect("fixture finding ID");
    plugin.fix.as_mut().unwrap().sql =
        Some(culprit_model::SuggestedSql::user_statement("SELECT 'private-plugin-value', 424242"));
    for output in [
        serde_json::to_string(&shareable(&report, &plugin)).unwrap(),
        serde_json::to_string(&finding_detail(&report, &plugin)).unwrap(),
        crate::export::finding_markdown_in(
            &crate::fixture_admission::admit_report(&report),
            &plugin,
            &ExportOptions::default(),
        )
        .unwrap(),
        crate::export::finding_html_in(
            &crate::fixture_admission::admit_report(&report),
            &plugin,
            &ExportOptions::default(),
        )
        .unwrap(),
    ] {
        assert!(!output.contains("private-plugin-value") && !output.contains("424242"));
    }
}

#[test]
fn shared_findings_explain_deadlock_collection_limits_without_exposing_private_notes() {
    for (fixture, expected, database_scoped) in [
        (include_str!("../../../../fixtures/mariadb-demo.report.json"), "most recent deadlock", false),
        (include_str!("../../../../fixtures/pg-demo.report.json"), "server log", true),
    ] {
        let mut report: Report = serde_json::from_str(fixture).unwrap();
        report.snapshot.deadlocks.as_mut().unwrap().note = Some("private-collector-endpoint".into());
        let shared = shared_report(&report);
        let note = shared.snapshot().deadlocks.as_ref().unwrap().note.as_deref().unwrap();
        assert!(note.contains(expected), "{note}");
        assert!(!note.contains("private-collector-endpoint"));
        let finding = shared.findings().iter().find(|f| f.check == "deadlocks");
        if database_scoped {
            let markdown = crate::export::finding_markdown_in(
                &crate::fixture_admission::admit_report(&report),
                finding.unwrap(),
                &ExportOptions::default(),
            )
            .unwrap();
            assert!(markdown.contains(expected), "{markdown}");
            assert!(!markdown.contains("private-collector-endpoint"));
        } else {
            assert!(finding.is_none(), "a shared server deadlock must not grade the selected database");
        }
    }
}

/// The demo's snapshot with values planted everywhere data can reach a scan: in statements, in plan predicates, and
/// in the values plans were compiled for, one of them holding a backtick and a quote to break naive parsing.
fn report_with_planted_values() -> Report {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut snapshot: culprit_core::SnapshotDraft = serde_json::from_str(&text).expect("snapshot");
    let w = snapshot.workload.as_mut().expect("workload");
    for q in &mut w.queries {
        q.text = format!("{} /* x */ AND note = N'PLANTED-1'", q.text);
        if let Some(plan) = &mut q.plan {
            plan.edit_portable(|plan_fields| {
                plan_fields.root.predicate = Some("[shop].[t].[c]=N'PLANTED-2' AND [d]=N'a`b'".into());
                Ok(())
            })
            .unwrap();
        }
        for p in &mut q.plans {
            p.compiled = Some("@p0 = N'x`y''z', @p1 = N'PLANTED-3', @p2 = (424242)".into());
        }
    }
    culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

#[test]
fn shared_text_projects_the_original_finding_without_sensitive_values() {
    let report = report_with_planted_values();
    let options = ExportOptions { redact: true, ..Default::default() };
    let shared = shared_report(&report);
    let mut outputs = vec![
        crate::export::report_markdown_in(&crate::fixture_admission::admit_report(&report), &options).unwrap(),
        crate::export::report_html_in(&crate::fixture_admission::admit_report(&report), &options).unwrap(),
    ];
    for f in &report.findings {
        outputs.push(
            crate::export::finding_markdown_in(&crate::fixture_admission::admit_report(&report), f, &options).unwrap(),
        );
        outputs.push(serde_json::to_string(&shareable(&report, f)).expect("json"));
    }
    for f in shared.findings() {
        outputs.push(serde_json::to_string(&finding_detail_shared(&report, f)).expect("json"));
    }
    for out in &outputs {
        for planted in ["PLANTED-1", "PLANTED-2", "PLANTED-3", "424242", "a`b", "x`y"] {
            assert!(!out.contains(planted), "{planted} left in:\n{out}");
        }
    }
    let ids = |findings: &[Finding]| findings.iter().map(|f| f.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(shared.findings()), ids(&report.findings));
}

#[test]
fn a_step_the_plan_puts_no_cost_on_gets_no_share_in_an_export() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    // MySQL costs the scan and nothing above it: no "100%" for the scan beside an uncosted filesort, and no "0%" for
    // the steps it doesn't cost. The export says why there is no share instead.
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mysql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let report =
        culprit_core::analysis::analyze_admitted(serde_json::from_str(&text).expect("snapshot"), &[], &roster, owner)
            .unwrap();
    let finding = report.findings.iter().find(|f| f.id == "heavy-query:19bd4ff468839ea3").expect("the scan's finding");
    let options = ExportOptions { redact: false, ..Default::default() };
    let markdown =
        crate::export::finding_markdown_in(&crate::fixture_admission::admit_report(&report), finding, &options)
            .unwrap();
    let line = markdown.lines().find(|l| l.starts_with("Plan:")).expect("its step");
    assert!(!line.contains("of the plan's cost"), "{line}");
    assert!(line.contains("has no cost of its own in the plan, so no share is given"), "{line}");
    let html =
        crate::export::finding_html_in(&crate::fixture_admission::admit_report(&report), finding, &options).unwrap();
    assert!(!html.contains("100% of the plan's cost") && html.contains("no share is given"), "{html}");
    let plan =
        report.snapshot.workload.as_ref().and_then(|w| w.query("19bd4ff468839ea3")?.plan.as_ref()).expect("plan");
    let table = crate::fixture_admission::fixture_plan_file(
        plan,
        "plan",
        culprit_model::plan::export::ExportFormat::Markdown,
        &options,
        "2026-11-22 12:30 UTC",
    )
    .unwrap()
    .contents;
    assert!(!table.contains("| 100% |") && !table.contains("| 0% |"), "{table}");
    assert!(table.contains("no share is given"), "{table}");
}

#[test]
fn a_total_wait_reads_to_the_second_as_its_title_says_it() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    // 152 s waiting: "2 min 32 s", as the finding's title says it, not a rounded "3 min" under it.
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let report =
        culprit_core::analysis::analyze_admitted(serde_json::from_str(&text).expect("snapshot"), &[], &roster, owner)
            .unwrap();
    let mut finding = report.findings[0].clone();
    finding.id = culprit_model::FindingId::parse("row-lock-waits:test").expect("fixture finding ID");
    finding.metrics = vec![
        culprit_model::Metric::said(
            culprit_model::key!("check.row_lock_waits.metric.time"),
            152_000.0,
            culprit_model::Unit::Ms,
        ),
        culprit_model::Metric::new("Average wait", 2_500.0, culprit_model::Unit::Ms),
    ];
    let options = ExportOptions { redact: false, ..Default::default() };
    let markdown =
        crate::export::finding_markdown_in(&crate::fixture_admission::admit_report(&report), &finding, &options)
            .unwrap();
    assert!(markdown.contains("2 min 32 s") && !markdown.contains("3 min"), "{markdown}");
    assert!(markdown.contains("2.5 s"), "{markdown}");
    let html =
        crate::export::finding_html_in(&crate::fixture_admission::admit_report(&report), &finding, &options).unwrap();
    assert!(html.contains("2 min 32 s"), "{html}");
}

#[test]
fn text_metrics_keep_their_label_and_full_escaped_evidence() {
    let (mut report, id) = report_quoting_values();
    let finding = report.findings.iter_mut().find(|f| f.id == id).expect("finding");
    let evidence = format!("{}\n<img src=x onerror=alert(1)> & details", "long_identifier_".repeat(30));
    finding.metrics = vec![
        culprit_model::Metric::new("Rows", 486_000.0, culprit_model::Unit::Rows),
        culprit_model::Metric::text("Evidence <label>", &evidence),
    ];
    // The recipes name the old metrics by their place.
    finding.facts.messages.metric_texts.clear();
    let finding = finding.clone();
    let options = ExportOptions { redact: false, ..Default::default() };
    for html in [
        crate::export::finding_html_in(&crate::fixture_admission::admit_report(&report), &finding, &options).unwrap(),
        crate::export::report_html_in(&crate::fixture_admission::admit_report(&report), &options).unwrap(),
    ] {
        assert!(html.contains(r#"<div class="fig"><div class="v">486K</div><div class="l">Rows</div>"#));
        assert!(html.contains(&format!(
            r#"<div class="fig metric-text"><div class="l">Evidence &lt;label&gt;</div><div class="v">{}</div>"#,
            culprit_plans::export::svg::escape(&evidence)
        )));
        assert!(!html.contains("<img src=x") && !html.contains("Evidence <label>"));
    }
}

#[test]
fn sharing_uses_retained_input_and_never_copies_private_archived_evidence() {
    let mut report = report_with_planted_values();
    let tables = report.analysis_input().tables.len();
    let mut collected = report.analysis_input().clone();
    collected.workload.as_mut().unwrap().queries[0].text = "SELECT 'ARCHIVED_PRIVATE_VALUE'".into();
    let evidence = report.evidence.as_mut().unwrap();
    evidence.collected = Some(Box::new(collected));
    evidence.recorded_changes.push(
        culprit_core::ChangeEvent::new(
            culprit_model::events::EventKind::Table,
            culprit_model::events::EventSource::Database,
            "private",
            "2026-10-10T00:00:00Z",
            "ARCHIVED_PRIVATE_CHANGE",
        )
        .detail(culprit_model::message!("core.events.when.at", time = "ARCHIVED_PRIVATE_DETAIL")),
    );
    report.snapshot.tables.clear();
    let roster = crate::fixture_admission::fixture_roster();
    let owner = roster.require(&report.analysis_input().server.engine).unwrap();
    let source = crate::analysis::digest_source(report.into(), &[], roster, owner).unwrap();
    assert!(source.evidence.is_none());
    let shared = crate::presentation::disclosure::report(&crate::fixture_admission::admit_report(&source)).unwrap();
    assert_eq!(shared.snapshot.tables.len(), tables);
    assert!(shared.evidence.is_none());
    let json = serde_json::to_string(&shared).unwrap();
    for private in [
        "ARCHIVED_PRIVATE_VALUE",
        "ARCHIVED_PRIVATE_CHANGE",
        "ARCHIVED_PRIVATE_DETAIL",
        "PLANTED-1",
        "PLANTED-2",
        "PLANTED-3",
    ] {
        assert!(!json.contains(private), "{private} escaped through shared replay evidence");
    }
}

fn report_label(report: &Report) -> &'static str {
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot = crate::resolve_snapshot(&report.snapshot, &roster).unwrap();
    let options = ExportOptions { redact: false, ..Default::default() };
    let scoped = ReportExport::new(report, snapshot, &options).unwrap().label();
    assert_eq!(scoped, snapshot.server().name());
    scoped
}

#[test]
fn scoped_mixed_owner_finding_export_labels_measured_reads_with_the_workload_unit() {
    culprit_model::i18n::scope("en", || {
        for (fixture, plan_source, expected) in [
            (
                include_str!("../../../../fixtures/pg-demo.report.json"),
                r#"{"query_block":{"select_id":1,"cost_info":{"query_cost":"1.00"},"table":{"table_name":"orders","access_type":"ref","key":"orders_status_idx","rows_examined_per_scan":1,"rows_produced_per_join":1,"cost_info":{"prefix_cost":"1.00"}}}}"#,
                "Its runs read 256 pages a run",
            ),
            (
                include_str!("../../../../fixtures/mysql-demo.report.json"),
                r#"[{"Plan":{"Node Type":"Index Scan","Schema":"public","Relation Name":"orders","Index Name":"orders_status_idx","Total Cost":1,"Plan Rows":1}}]"#,
                "Its runs read 256 rows examined a run",
            ),
        ] {
            let mut report: Report = serde_json::from_str(fixture).unwrap();
            let plan = crate::fixture_admission::parse_plan_fixture(plan_source).unwrap();
            assert_ne!(plan.engine, report.snapshot.server.engine);
            let mut finding = report.findings[0].clone();
            let row = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
            row.executions = 1.0;
            row.rows = Some(1.0);
            row.logical_reads = Some(256.0);
            row.plans.clear();
            row.plan_id = None;
            row.plan_history = None;
            finding.queries = vec![culprit_model::finding::QueryRef {
                id: row.id.clone(),
                plan_node: Some(plan.root.id),
                note: None,
            }];
            row.plan = Some(plan);

            let roster = culprit_portable_roster::builtin_roster();
            let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
            let options = ExportOptions { redact: false, ..Default::default() };
            for export in [finding_html_in, finding_markdown_in] {
                let text = export(&admitted, &finding, &options).unwrap();
                assert!(text.contains(expected), "{text}");
            }
        }
    });
}

#[test]
fn scoped_report_exports_mask_literals_in_a_referenced_foreign_plan_grammar() {
    culprit_model::i18n::scope("en", || {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut finding = report.findings[0].clone();
        finding.check = culprit_model::CheckId::parse("external-check").expect("fixture check ID");
        finding.id = culprit_model::FindingId::new(&finding.check, "orders").expect("fixture finding ID");
        let sql = "SELECT $body$foreign-finding-marker$body$, 'snapshot-finding-marker'";
        finding.summary = format!("Observed `{sql}`");
        finding.fix = Some(culprit_model::Fix {
            summary: "Review the statement".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
            cost: None,
        });
        let plan = crate::fixture_admission::parse_plan_fixture(
            r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100}}]"#,
        )
        .unwrap();
        let workload = report.snapshot.workload.as_mut().unwrap();
        let row = &mut workload.queries[0];
        row.plan = Some(plan);
        row.plan_history = None;
        finding.queries = vec![culprit_model::finding::QueryRef { id: row.id.clone(), plan_node: None, note: None }];
        report.findings = vec![finding.clone()];

        let roster = culprit_portable_roster::builtin_roster();
        let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        let options = ExportOptions { redact: true, ..Default::default() };
        for text in [
            finding_html_in(&admitted, &finding, &options).unwrap(),
            finding_markdown_in(&admitted, &finding, &options).unwrap(),
            report_html_in(&admitted, &options).unwrap(),
            report_markdown_in(&admitted, &options).unwrap(),
        ] {
            assert!(!text.contains("foreign-finding-marker"), "{text}");
            assert!(!text.contains("snapshot-finding-marker"), "{text}");
        }
    });
}

#[test]
fn scoped_finding_exports_use_catalog_corroboration_for_plugin_display_names() {
    culprit_model::i18n::scope("en", || {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut finding = report.findings[0].clone();
        finding.check = culprit_model::CheckId::parse("external-check").expect("fixture check ID");
        finding.id = culprit_model::FindingId::new(&finding.check, "orders").expect("fixture finding ID");
        finding.queries.clear();
        let literal = "orders 'display-marker'";
        let table = report.snapshot.tables.first().unwrap().clone();
        let roster = culprit_portable_roster::builtin_roster();
        let safe = ExportOptions::default();
        let raw = ExportOptions { redact: false, ..Default::default() };
        for (name, corroborate, expected) in
            [(literal, false, "…"), (literal, true, literal), ("orders", false, "orders")]
        {
            report.snapshot.tables[0] = table.clone();
            if corroborate {
                report.snapshot.tables[0].name = name.into();
            }
            finding.subject =
                culprit_model::finding::Subject { kind: culprit_model::finding::SubjectKind::Table, name: name.into() };
            finding.facts.catalog_refs = vec![culprit_model::finding::CatalogObjectRef::Table {
                schema: table.schema.clone(),
                table: name.into(),
            }];
            finding.facts.table = Some(name.into());
            finding.summary = "Observed a statement from 'export-literal-marker'".into();
            report.findings = vec![finding.clone()];

            let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
            let sharing = super::ReportExport::new(&report, *admitted.snapshot(), &safe).unwrap();
            let projected = sharing.finding(&finding).unwrap();
            assert_eq!(projected.subject.name, expected);
            assert_eq!(projected.facts.table.as_deref(), Some(expected));
            assert_eq!(projected.facts.catalog_refs, finding.facts.catalog_refs);
            let unredacted = super::ReportExport::new(&report, *admitted.snapshot(), &raw).unwrap();
            assert_eq!(unredacted.finding(&finding).unwrap().subject.name, name);
            assert_eq!(finding.subject.name, name);

            // These documents render prose, while the display-name values are tested on their shared projection.
            for render in [finding_html_in, finding_markdown_in] {
                let redacted = render(&admitted, &finding, &safe).unwrap();
                assert!(!redacted.contains("export-literal-marker"), "{redacted}");
                assert!(render(&admitted, &finding, &raw).unwrap().contains("export-literal-marker"));
            }
        }
    });
}

#[test]
fn scoped_report_summaries_use_the_masked_impact_beyond_the_detail_limits() {
    culprit_model::i18n::scope("en", || {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut finding = report.findings[0].clone();
        finding.check = culprit_model::CheckId::parse("external-check").expect("fixture check ID");
        finding.id = culprit_model::FindingId::new(&finding.check, "orders").expect("fixture finding ID");
        finding.title = "An externally supplied finding".into();
        finding.impact.label = "Rows for 'impact-sample'".into();
        finding.metrics =
            vec![culprit_model::Metric::new("Rows from 'metric-sample'", 42.0, culprit_model::Unit::Rows)];
        let row = &mut report.snapshot.workload.as_mut().unwrap().queries[0];
        row.plan = Some(
            crate::fixture_admission::parse_plan_fixture(
                r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100}}]"#,
            )
            .unwrap(),
        );
        row.plan_history = None;
        // A missing reference still needs the safe label even when another reference resolves.
        finding.queries = vec![
            culprit_model::finding::QueryRef { id: row.id.clone(), plan_node: None, note: None },
            culprit_model::finding::QueryRef { id: "missing-order-query".into(), plan_node: None, note: None },
        ];
        report.findings = report.findings.into_iter().cycle().take(10).collect();
        assert_eq!(report.findings.len(), 10);
        report.findings.push(finding.clone());

        let roster = culprit_portable_roster::builtin_roster();
        let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
        let redacted = ExportOptions { redact: true, ..Default::default() };
        let summary = report_markdown_in(&admitted, &redacted).unwrap();
        let summary_row = summary.lines().rfind(|line| line.starts_with('|')).unwrap();
        assert!(summary_row.ends_with("| … | … |"), "{summary_row}");
        assert!(!summary.contains("impact-sample"), "{summary}");

        let detail = finding_markdown_in(&admitted, &finding, &redacted).unwrap();
        assert!(!detail.contains(&finding.title) && detail.contains("- …: **"));
        assert!(!detail.contains("impact-sample") && !detail.contains("metric-sample"));
        let html = report_html_in(&admitted, &redacted).unwrap();
        let html_summary = html.rsplit_once(r#"<li><span class="tag">"#).unwrap().1;
        assert!(html_summary.starts_with("…</span>") && html_summary.contains(">…</div>"), "{html_summary}");
        assert!(!html.contains(&finding.title));
        assert!(!html.contains("impact-sample") && !html.contains("metric-sample"));
        let raw = ExportOptions { redact: false, ..Default::default() };
        assert!(report_markdown_in(&admitted, &raw).unwrap().contains("impact-sample"));
        assert!(report_html_in(&admitted, &raw).unwrap().contains("impact-sample"));
        assert!(finding_markdown_in(&admitted, &finding, &raw).unwrap().contains("metric-sample"));
    });
}

#[test]
fn shared_demo_exports_keep_is_not_null_and_recorded_product_quotes_a1_a2() {
    culprit_model::i18n::scope("en", || {
        let roster = culprit_portable_roster::builtin_roster();
        let redacted = ExportOptions { redact: true, ..Default::default() };

        // A1 & A2 (MSSQL): missing-index keeps `IS NOT NULL`; last-actual-plans keeps `pick "Last run"`.
        let mssql: Report = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
        let mssql_admitted = culprit_core::ResolvedReport::resolve(&mssql, &roster).unwrap();

        let missing_index = mssql
            .findings
            .iter()
            .find(|f| f.id == "missing-index:shop.order_items(order_id)")
            .expect("mssql missing-index finding");
        let missing_md = finding_markdown_in(&mssql_admitted, missing_index, &redacted).unwrap();
        assert!(missing_md.contains("IS NOT NULL"), "A1: expected IS NOT NULL in:\n{missing_md}");
        assert!(!missing_md.contains("IS NOT ?"), "A1: IS NOT NULL was over-masked in:\n{missing_md}");

        let last_plans = mssql
            .findings
            .iter()
            .find(|f| f.id == "last-actual-plans:last-query-plan-stats")
            .expect("mssql last-actual-plans finding");
        let last_plans_md = finding_markdown_in(&mssql_admitted, last_plans, &redacted).unwrap();
        assert!(
            last_plans_md.contains("pick \"Last run\""),
            "A2: expected product quote pick \"Last run\" in:\n{last_plans_md}"
        );
        assert!(!last_plans_md.contains("pick \"?\""), "A2: product quote was masked in:\n{last_plans_md}");

        // A2 (PostgreSQL): deadlocks:counter keeps `Find "deadlock detected"`.
        let pg: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let pg_admitted = culprit_core::ResolvedReport::resolve(&pg, &roster).unwrap();
        let deadlocks = pg.findings.iter().find(|f| f.id == "deadlocks:counter").expect("pg deadlocks:counter finding");
        let deadlocks_md = finding_markdown_in(&pg_admitted, deadlocks, &redacted).unwrap();
        assert!(
            deadlocks_md.contains("Find \"deadlock detected\""),
            "A2: expected product quote Find \"deadlock detected\" in:\n{deadlocks_md}"
        );
        assert!(!deadlocks_md.contains("Find \"?\""), "A2: product quote was masked in:\n{deadlocks_md}");
    });
}

#[test]
fn redacted_disclosure_uses_expression_entry_for_predicates_defaults_and_index_filters_r43b_h3() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let mut snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    snapshot.columns[0].default = Some("coalesce(status, 'open')".into());
    snapshot.indexes[0].filter = Some("status = 'open' AND total > 100".into());
    let plan =
        snapshot.workload.as_mut().unwrap().queries.iter_mut().find_map(|q| q.plan.as_mut()).expect("pg demo plan");
    plan.edit_portable(|p| {
        p.root.predicate = Some("status = 'open' AND amount > 100".into());
        p.root.seek_predicate = Some("tenant_id = 42".into());
        Ok(())
    })
    .unwrap();
    let policy = culprit_model::disclosure::SqlDisclosure::redacted(owner);
    let published = culprit_model::disclosure::publish_plan(plan, policy).unwrap();
    assert_eq!(
        published.portable().root.predicate.as_deref(),
        Some("status = '?' AND amount > ?"),
        "publish_plan must route node.predicate through expression redaction, not statement redaction"
    );
    assert_eq!(
        published.portable().root.seek_predicate.as_deref(),
        Some("tenant_id = ?"),
        "publish_plan must route node.seek_predicate through expression redaction, not statement redaction"
    );

    let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let admitted = culprit_core::ResolvedReport::resolve(&report, &roster).unwrap();
    let disclosed = crate::presentation::disclosure::report(&admitted).unwrap();
    assert_eq!(
        disclosed.snapshot.columns[0].default.as_deref(),
        Some("coalesce(status, '?')"),
        "presentation::disclosure::report must route column.default through expression redaction"
    );
    assert_eq!(
        disclosed.snapshot.indexes[0].filter.as_deref(),
        Some("status = '?' AND total > ?"),
        "presentation::disclosure::report must route index.filter through expression redaction"
    );
}

#[test]
fn verification_markdown_withholds_unredacted_fields_by_default_and_rebuilds_summary() {
    use culprit_model::reports::verification::{Verification, VerifiedFinding, VerifyStatus};

    culprit_model::i18n::scope("en", || {
        let v = Verification {
            connection: "prod".into(),
            before_report_id: Some("canary-before-report-id".into()),
            after_report_id: Some("canary-after-report-id".into()),
            before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
            after_taken_at: "2026-10-11T14:00:00Z".into(),
            summary: "POISONED_VERIFY_SUMMARY_CANARY".into(),
            findings: vec![
                VerifiedFinding {
                    id: "missing-index:canary_db.shop.orders(secret_col)".into(),
                    title: "CANARY_FIXED_TITLE secret_customer_table".into(),
                    status: VerifyStatus::Fixed,
                    before: Some("CANARY_BEFORE_IMPACT".into()),
                    after: None,
                    note: Some("CANARY_FIXED_NOTE".into()),
                },
                VerifiedFinding {
                    id: "slow-query:query-7".into(),
                    title: "CANARY_STILL_TITLE".into(),
                    status: VerifyStatus::StillPresent,
                    before: Some("CANARY_STILL_BEFORE".into()),
                    after: Some("CANARY_STILL_AFTER".into()),
                    note: Some("CANARY_STILL_NOTE".into()),
                },
            ],
            new_findings: vec![VerifiedFinding {
                id: "unused-index:canary_db.shop.ix_new".into(),
                title: "CANARY_NEW_TITLE".into(),
                status: VerifyStatus::New,
                before: None,
                after: Some("CANARY_NEW_AFTER".into()),
                note: Some("CANARY_NEW_NOTE".into()),
            }],
        };

        let redacted_md = verification_markdown(&v, &ExportOptions::default());
        for canary in [
            "canary-before-report-id",
            "canary-after-report-id",
            "CANARY_BAD_BEFORE_TIME",
            "POISONED_VERIFY_SUMMARY_CANARY",
            "canary_db",
            "secret_col",
            "CANARY_FIXED_TITLE",
            "secret_customer_table",
            "CANARY_BEFORE_IMPACT",
            "CANARY_FIXED_NOTE",
            "CANARY_STILL_TITLE",
            "CANARY_STILL_BEFORE",
            "CANARY_STILL_AFTER",
            "CANARY_STILL_NOTE",
            "CANARY_NEW_TITLE",
            "CANARY_NEW_AFTER",
            "CANARY_NEW_NOTE",
        ] {
            assert!(!redacted_md.contains(canary), "redacted verification_markdown leaked `{canary}`:\n{redacted_md}");
        }
        assert!(redacted_md.contains("1 of 2 fixed; 1 still present. 1 new finding."), "{redacted_md}");
        assert!(redacted_md.contains("✅ Fixed: …"), "{redacted_md}");
        assert!(redacted_md.contains("⏳ Still present: …"), "{redacted_md}");
        assert!(redacted_md.contains("🆕 New: …"), "{redacted_md}");

        let raw_md = verification_markdown(&v, &ExportOptions { redact: false, ..Default::default() });
        // Unredacted export still escapes Markdown. The title is present; emphasis characters are not left live.
        assert!(raw_md.contains(r"CANARY\_FIXED\_TITLE"), "{raw_md}");
        assert!(raw_md.contains(r"CANARY\_STILL\_NOTE"), "{raw_md}");
        assert!(raw_md.contains(r"CANARY\_NEW\_TITLE"), "{raw_md}");
    });
}
