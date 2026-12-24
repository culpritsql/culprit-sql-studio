use crate::fixture_admission::parse_plan_fixture as parse_plan;
use culprit_plans::export::*;

const EXPORTED_AT: &str = "2026-11-22 12:30 UTC";

#[test]
fn comparison_exports_rebuild_scenarios_from_redacted_plans() {
    let snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut a = snapshot.queries().iter().find_map(|q| q.plan.clone()).unwrap();
    let mut b = a.clone();
    a.facts_mut().compiled_parameters = Some("@p0 = N'private-first-canary'".into());
    b.facts_mut().compiled_parameters = Some("@p0 = N'private-second-canary'".into());
    let diff = crate::fixture_admission::fixture_plan_diff(&a, "A", &b, "B");
    let diff_wire = serde_json::to_string(&diff).unwrap();
    assert!(!diff_wire.contains("private-first-canary"));
    assert!(!diff_wire.contains("private-second-canary"));
    for redacted in [true, false] {
        let options = if redacted { ExportOptions::default() } else { ExportOptions::for_local_reader() };
        for output in [
            crate::fixture_admission::fixture_diff_file(
                (&a, "A"),
                (&b, "B"),
                culprit_model::plan::export::ExportFormat::Html,
                &options,
                EXPORTED_AT,
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_diff_file(
                (&a, "A"),
                (&b, "B"),
                culprit_model::plan::export::ExportFormat::Markdown,
                &options,
                EXPORTED_AT,
            )
            .unwrap()
            .contents,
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
    assert_eq!(plan_engine_label_in(crate::plan_boundary::portable_input(&plan)), "MariaDB");
    // A plan opened from a saved JSON file can carry any properties.
    plan.edit_portable(|plan| {
        for key in ["flavor", "server_version", "query_cost", "dop"] {
            plan.props.insert(key.into(), "<img src=x onerror=alert(1)>".into());
        }
        Ok(())
    })
    .unwrap();
    plan.facts_mut().flavor = Some("<img src=x onerror=alert(1)>".into());
    plan.facts_mut().server_version = Some("<img src=x onerror=alert(1)>".into());
    assert_eq!(plan_engine_label_in(crate::plan_boundary::portable_input(&plan)), "MySQL");
    let options = ExportOptions::default();
    let page = crate::fixture_admission::fixture_plan_file(
        &plan,
        "Plan",
        culprit_model::plan::export::ExportFormat::Html,
        &options,
        EXPORTED_AT,
    )
    .unwrap()
    .contents;
    assert!(!page.contains("onerror"), "plan page");
    assert!(
        !crate::fixture_admission::fixture_diff_file(
            (&plan, "A"),
            (&plan, "B"),
            culprit_model::plan::export::ExportFormat::Html,
            &options,
            EXPORTED_AT
        )
        .unwrap()
        .contents
        .contains("onerror"),
        "diff page"
    );
}

#[test]
fn caller_owned_clock_makes_plan_and_comparison_exports_deterministic_without_touching_native_text() {
    let plan = parse_plan(include_str!("../plans/pg-index.json")).unwrap();
    let options = ExportOptions::default();
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let first = crate::fixture_admission::fixture_plan_file(&plan, "Plan", format, &options, EXPORTED_AT).unwrap();
        let second = crate::fixture_admission::fixture_plan_file(&plan, "Plan", format, &options, EXPORTED_AT).unwrap();
        assert_eq!(first.contents, second.contents);
        assert!(first.contents.contains(EXPORTED_AT));
        let first = crate::fixture_admission::fixture_diff_file(
            (&plan, "Before"),
            (&plan, "After"),
            format,
            &options,
            EXPORTED_AT,
        )
        .unwrap();
        let second = crate::fixture_admission::fixture_diff_file(
            (&plan, "Before"),
            (&plan, "After"),
            format,
            &options,
            EXPORTED_AT,
        )
        .unwrap();
        assert_eq!(first.contents, second.contents);
        assert!(first.contents.contains(EXPORTED_AT));
    }
    let native =
        crate::fixture_admission::fixture_plan_file(&plan, "Plan", ExportFormat::Native, &options, EXPORTED_AT)
            .unwrap();
    assert_eq!(
        native.contents,
        culprit_plans::redact::redact_native_in(
            plan.raw.as_deref().unwrap(),
            crate::fixture_admission::admit_plan(&plan).policy()
        )
    );
    assert!(!native.contents.contains(EXPORTED_AT));
}

#[test]
fn an_explicit_footer_clock_is_text_in_html_and_markdown() {
    let plan = parse_plan(include_str!("../plans/pg-index.json")).unwrap();
    let supplied_time = "<script>alert(1)</script> & caller label";
    for output in [
        crate::fixture_admission::fixture_plan_file(
            &plan,
            "Plan",
            culprit_model::plan::export::ExportFormat::Html,
            &ExportOptions::default(),
            supplied_time,
        )
        .unwrap()
        .contents,
        crate::fixture_admission::fixture_plan_file(
            &plan,
            "Plan",
            culprit_model::plan::export::ExportFormat::Markdown,
            &ExportOptions::default(),
            supplied_time,
        )
        .unwrap()
        .contents,
    ] {
        assert!(!output.contains("<script>"));
        assert!(output.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; caller label"));
    }
}

mod redact_plan_tests {
    use crate::fixture_admission::admit_plan;
    use culprit_model::t;

    #[test]
    fn plan_redaction_keeps_scan_restrictions_from_facts_even_when_the_prose_matches() {
        let snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut plan = snapshot
            .queries()
            .iter()
            .filter_map(|q| q.plan.clone())
            .find(|p| {
                culprit_core::analysis::plan_presentation::insights_in(
                    culprit_core::analysis::plan_presentation::PlanInput::from_view(
                        crate::fixture_admission::admit_plan(p),
                    ),
                )
                .unwrap()
                .items
                .iter()
                .any(|i| i.area == culprit_model::plan::InsightArea::Index)
            })
            .expect("a plan with index advice");
        let mut source =
            culprit_core::analysis::plan_presentation::insight_set_in(admit_plan(&plan)).unwrap().insights().clone();
        source.scan_context = Some(true);
        for item in &mut source.items {
            item.scan_context = Some(true);
            item.severity = culprit_model::Severity::Low;
            item.fix_sql = None;
        }
        plan.edit_portable(|plan| {
            plan.insights = Some(source);
            Ok(())
        })
        .unwrap();
        for language in ["en", "fr", "de"] {
            culprit_model::i18n::scope(language, || {
                let redacted = culprit_core::analysis::plan_presentation::redact_plan_in(admit_plan(&plan)).unwrap();
                let insights = redacted.insights.as_ref().unwrap();
                assert_eq!(insights.scan_context, Some(true));
                assert!(insights.note.as_deref().unwrap().contains(&t!("core.redact.plan.scan_context")));
                for item in &insights.items {
                    assert_eq!(item.severity, culprit_model::Severity::Low);
                    assert!(item.fix_sql.is_none());
                    assert_eq!(item.verify, t!("core.redact.plan.verify_context"));
                    if item.area == culprit_model::plan::InsightArea::Index {
                        assert_eq!(item.fix, t!("core.redact.plan.index_context"));
                    }
                }
            });
        }
    }
}
