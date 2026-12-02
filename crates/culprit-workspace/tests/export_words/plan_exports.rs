use culprit_plans::{export::*, parse_plan, plan_diff_named};

const EXPORTED_AT: &str = "2026-11-22 12:30 UTC";

#[test]
fn comparison_exports_rebuild_scenarios_from_redacted_plans() {
    let snapshot: culprit_core::Snapshot =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut a = snapshot.queries().iter().find_map(|q| q.plan.clone()).unwrap();
    let mut b = a.clone();
    a.facts_mut().compiled_parameters = Some("@p0 = N'private-first-canary'".into());
    b.facts_mut().compiled_parameters = Some("@p0 = N'private-second-canary'".into());
    let diff = plan_diff_named(&a, "A", &b, "B");
    assert!(serde_json::to_string(&diff).unwrap().contains("private-first-canary"));
    for redacted in [true, false] {
        let options = ExportOptions { redact: redacted, ..Default::default() };
        for output in [
            diff_html(&a, &b, &diff, "A", "B", &options, EXPORTED_AT),
            diff_markdown(&a, &b, &diff, "A", "B", &options, EXPORTED_AT),
        ] {
            assert_eq!(output.contains("private-first-canary"), !redacted);
            assert_eq!(output.contains("private-second-canary"), !redacted);
        }
    }
}

#[test]
fn a_plan_file_never_puts_markup_into_an_html_page() {
    let text = include_str!("../plans/mariadb-index.json");
    let mut plan = parse_plan(text).unwrap();
    assert_eq!(plan_engine_label(&plan), "MariaDB");
    // A plan opened from a saved JSON file can carry any properties.
    for key in ["flavor", "server_version", "query_cost", "dop"] {
        plan.props.insert(key.into(), "<img src=x onerror=alert(1)>".into());
    }
    plan.facts_mut().flavor = Some("<img src=x onerror=alert(1)>".into());
    plan.facts_mut().server_version = Some("<img src=x onerror=alert(1)>".into());
    assert_eq!(plan_engine_label(&plan), "MySQL");
    let options = ExportOptions::default();
    let page = plan_html(&plan, "Plan", &options, EXPORTED_AT);
    assert!(!page.contains("onerror"), "plan page");
    let diff = plan_diff_named(&plan, "A", &plan, "B");
    assert!(!diff_html(&plan, &plan, &diff, "A", "B", &options, EXPORTED_AT).contains("onerror"), "diff page");
}

#[test]
fn caller_owned_clock_makes_plan_and_comparison_exports_deterministic_without_touching_native_text() {
    let plan = parse_plan(include_str!("../plans/pg-index.json")).unwrap();
    let options = ExportOptions::default();
    let difference = plan_diff_named(&plan, "Before", &plan, "After");
    let comparison =
        DiffExport { before: &plan, after: &plan, difference: &difference, before_name: "Before", after_name: "After" };
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let first = export_plan(&plan, "Plan", format, &options, EXPORTED_AT).unwrap();
        let second = export_plan(&plan, "Plan", format, &options, EXPORTED_AT).unwrap();
        assert_eq!(first.contents, second.contents);
        assert!(first.contents.contains(EXPORTED_AT));
        let first = export_diff(&comparison, format, &options, EXPORTED_AT).unwrap();
        let second = export_diff(&comparison, format, &options, EXPORTED_AT).unwrap();
        assert_eq!(first.contents, second.contents);
        assert!(first.contents.contains(EXPORTED_AT));
    }
    let native = export_plan(&plan, "Plan", ExportFormat::Native, &options, EXPORTED_AT).unwrap();
    assert_eq!(native.contents, plan_native(&plan, &options).unwrap());
    assert!(!native.contents.contains(EXPORTED_AT));
}

#[test]
fn an_explicit_footer_clock_is_text_in_html_and_markdown() {
    let plan = parse_plan(include_str!("../plans/pg-index.json")).unwrap();
    let supplied_time = "<script>alert(1)</script> & caller label";
    for output in [
        plan_html(&plan, "Plan", &ExportOptions::default(), supplied_time),
        plan_markdown(&plan, "Plan", &ExportOptions::default(), supplied_time),
    ] {
        assert!(!output.contains("<script>"));
        assert!(output.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; caller label"));
    }
}

mod redact_plan_tests {
    use culprit_core::t;
    use culprit_plans::redact_plan;

    #[test]
    fn plan_redaction_keeps_scan_restrictions_from_facts_even_when_the_prose_matches() {
        let snapshot: culprit_core::Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut plan = snapshot
            .queries()
            .iter()
            .filter_map(|q| q.plan.clone())
            .find(|p| culprit_plans::insights::insights(p).iter().any(|i| i.area == culprit_core::InsightArea::Index))
            .expect("a plan with index advice");
        culprit_plans::insights::annotate(&mut plan);
        let source = plan.insights.as_mut().unwrap();
        source.scan_context = Some(true);
        for item in &mut source.items {
            item.scan_context = Some(true);
            item.severity = culprit_core::Severity::Low;
            item.fix_sql = None;
        }
        for language in ["en", "fr", "de"] {
            culprit_core::i18n::scope(language, || {
                let redacted = redact_plan(&plan);
                let insights = redacted.insights.unwrap();
                assert_eq!(insights.scan_context, Some(true));
                assert!(insights.note.unwrap().contains(&t!("core.redact.plan.scan_context")));
                for item in &insights.items {
                    assert_eq!(item.severity, culprit_core::Severity::Low);
                    assert!(item.fix_sql.is_none());
                    assert_eq!(item.verify, t!("core.redact.plan.verify_context"));
                    if item.area == culprit_core::InsightArea::Index {
                        assert_eq!(item.fix, t!("core.redact.plan.index_context"));
                    }
                }
            });
        }
    }
}
