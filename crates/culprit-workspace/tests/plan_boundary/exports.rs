use super::*;
use culprit_core::engines::PlanView;
use culprit_model::EngineRefusal;
use culprit_plans::{
    CompareCatalogs,
    export::{
        ExportFormat, ExportOptions, export_diff_in, export_plan_in, file_stem, native_extension, plan_engine_label_in,
    },
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::{BuiltinPlanExt, engine_ids as ids};
const EXPORTED_AT: &str = "2026-11-22 12:30 UTC";

#[test]
fn plan_policy_saved_flavor_label_matrix() {
    let mut plan = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let engine = owner.id();
        super::edit(&mut plan, |plan| plan.engine = engine.clone());
        for (flavor, recognizes) in [
            (None, false),
            (Some("mariadb"), true),
            (Some("mArIaDb"), true),
            (Some("x-mariadb"), false),
            (Some("mariadb-11"), false),
            (Some(" mariadb"), false),
            (Some("mariadb "), false),
            (Some("timescale"), false),
            (Some("TimescaleDB"), false),
            (Some(""), false),
        ] {
            plan.facts_mut().flavor = flavor.map(str::to_owned);
            for version in [None, Some("10.6.1-MariaDB")] {
                plan.facts_mut().server_version = version.map(str::to_owned);
                let expected = if engine == ids::MYSQL && recognizes { "MariaDB" } else { owner.label() };
                assert_eq!(
                    plan_engine_label_in(super::portable_input(&plan)),
                    expected,
                    "{engine} {flavor:?} {version:?}"
                );
            }
        }
    }
}

#[test]
fn scoped_plan_and_diff_exports_preserve_names_and_native_text() {
    let roster = culprit_portable_roster::builtin_roster();
    let before = crate::fixture_admission::parse_plan_fixture(
        r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100,"Filter":"(status = 'open'::text)"}}"#,
    )
    .unwrap();
    let after = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
    let before_view = PlanView::resolve(&before, &roster).unwrap();
    let after_view = PlanView::resolve(&after, &roster).unwrap();
    for redact in [true, false] {
        let options = ExportOptions { redact, notes: Vec::new() };
        for format in [ExportFormat::Markdown, ExportFormat::Html, ExportFormat::Native] {
            let file = export_plan_in(
                before_view.wire(),
                "Before",
                format,
                &options,
                EXPORTED_AT,
                crate::plan_io::scope(&roster),
            )
            .unwrap();
            let extension = match format {
                ExportFormat::Markdown => "md",
                ExportFormat::Html => "html",
                ExportFormat::Native => "json",
            };
            let stem = if redact { "plan" } else { "before" };
            assert_eq!(file.name, format!("{stem}.{extension}"));
            assert_eq!(file.format, format);
            if format == ExportFormat::Native && !redact {
                assert_eq!(file.contents, before.raw.as_deref().unwrap());
            }
        }
        for format in [ExportFormat::Markdown, ExportFormat::Html] {
            let scoped = export_diff_in(
                (before_view.wire(), "Before"),
                (after_view.wire(), "After"),
                CompareCatalogs::default(),
                format,
                &options,
                EXPORTED_AT,
                crate::plan_io::scope(&roster),
            )
            .unwrap();
            let stem = if redact { "compare" } else { "compare-before-after" };
            let extension = if format == ExportFormat::Markdown { "md" } else { "html" };
            assert_eq!(scoped.name, format!("{stem}.{extension}"));
            assert_eq!(scoped.format, format);
            assert!(scoped.contents.contains("orders"));
        }
    }
}

#[test]
fn scoped_share_and_redacted_exports_preserve_the_native_companion() {
    use culprit_portable_roster::AnyNativePlan;
    use culprit_yugabyte_portable::plan::{DocdbMetrics, YugabytePlanFacts};

    let mut before = crate::fixture_admission::parse_plan_fixture(
        r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100,"Filter":"(status = 'open'::text)"}}]"#,
    )
    .unwrap();
    super::edit(&mut before, |plan| plan.engine = ids::YUGABYTE);
    let node = before.root.id;
    before
        .set_native(Some(AnyNativePlan::Yugabyte(Box::new(YugabytePlanFacts {
            nodes: [(node, DocdbMetrics { read_requests: Some(0.0), ..Default::default() })].into(),
            ..Default::default()
        }))))
        .unwrap();
    let after = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
    let postgres = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
    assert!(PlanView::resolve(&before, &postgres).is_err());
    let full = culprit_portable_roster::builtin_roster();
    let before_view = PlanView::resolve(&before, &full).unwrap();
    let after_view = PlanView::resolve(&after, &full).unwrap();
    let redacted = crate::plan_boundary::redact_fixture(before_view);
    assert!(redacted.yugabyte_facts().unwrap().nodes.contains_key(&node));
    assert_eq!(redacted.engine, ids::YUGABYTE);
    assert!(!serde_json::to_string(&redacted).unwrap().contains("'open'"));
    let options = ExportOptions::default();
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let extension = if format == ExportFormat::Markdown { "md" } else { "html" };
        let single =
            export_plan_in(before_view.wire(), "Before", format, &options, EXPORTED_AT, crate::plan_io::scope(&full))
                .unwrap();
        assert_eq!(single.name, format!("plan.{extension}"));
        let comparison = export_diff_in(
            (before_view.wire(), "Before"),
            (after_view.wire(), "After"),
            CompareCatalogs::default(),
            format,
            &options,
            EXPORTED_AT,
            crate::plan_io::scope(&full),
        )
        .unwrap();
        assert_eq!(comparison.name, format!("compare.{extension}"));
        for file in [single, comparison] {
            assert!(file.contents.contains("orders"));
            assert!(!file.contents.contains("'open'"));
        }
    }

    let deep = crate::fixture_admission::unary_plan_fields(&before, 160);
    let before = Plan::from_parts(deep, before.native().cloned()).unwrap();
    assert_eq!(before.depth(), 160);
    assert_eq!(PlanView::resolve(&before, &full).err(), Some(EngineRefusal::DepthLimit));
    assert_eq!(PlanView::resolve(&before, &postgres).err(), Some(EngineRefusal::DepthLimit));
}

#[test]
fn landing_two_pin_standalone_share_export_uses_only_the_plan() {
    let plan = crate::fixture_admission::parse_plan_fixture(
        r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"items","Plan Rows":1,"Total Cost":0.001}}]"#,
    )
    .unwrap();
    let markdown = crate::fixture_admission::fixture_plan_file(
        &plan,
        "Items",
        ExportFormat::Markdown,
        &ExportOptions::default(),
        EXPORTED_AT,
    )
    .unwrap()
    .contents;
    assert!(
        markdown
            .lines()
            .any(|line| { line == "_The plan as a whole is cheap, so no share of its cost is put on one step._" }),
        "{markdown}"
    );
}

#[test]
fn file_names_are_short_safe_and_lowercase() {
    assert_eq!(
        file_stem("A type mismatch on customers.email stops a read"),
        "a-type-mismatch-on-customers-email-stops-a-read"
    );
    assert_eq!(file_stem("../../etc/passwd"), "etc-passwd");
    assert_eq!(file_stem("   "), "culprit");
    assert!(file_stem(&"x".repeat(500)).len() <= 61);
}

#[test]
fn native_exports_keep_the_engine_format() {
    let (plan_facts, node_facts) = (
        serde_json::to_value(culprit_model::plan::PlanFacts::default()).unwrap(),
        serde_json::to_value(culprit_model::plan::PlanNodeFacts::default()).unwrap(),
    );
    let mut plan: Plan = serde_json::from_value(serde_json::json!({
        "plan_version": 1, "engine": "postgres", "kind": "estimated", "statement": null, "total_cost": 1.0, "warnings": [],
        "index_hints": [], "props": {}, "facts": plan_facts, "raw": "[{\"Plan\": {}}]",
        "root": {"id": 0, "op": "Seq Scan", "kind": "scan", "detail": null, "object": "orders", "index": null,
            "seek_predicate": null, "predicate": "(status = 'open'::text)", "est_rows": 1.0, "est_executions": 1.0,
            "act_rows": null, "act_executions": null, "rows_read": null, "table_rows": null, "subtree_cost": 1.0,
            "self_cost": 1.0, "act_time_ms": null, "warnings": [], "props": {}, "facts": node_facts, "children": []}
    }))
    .unwrap();
    assert_eq!(native_extension(&plan), "json");
    super::edit(&mut plan, |plan| plan.raw = Some("Seq Scan on orders  (cost=0.00..1.00 rows=1 width=4)".into()));
    assert_eq!(native_extension(&plan), "txt");
    super::edit(&mut plan, |plan| plan.raw = Some("<ShowPlanXML/>".into()));
    assert_eq!(native_extension(&plan), "sqlplan");
    super::edit(&mut plan, |plan| plan.raw = None);
    assert!(
        crate::fixture_admission::fixture_plan_file(
            &plan,
            "Orders",
            ExportFormat::Native,
            &ExportOptions::default(),
            EXPORTED_AT,
        )
        .is_err()
    );
}

#[test]
fn redaction_is_on_unless_asked() {
    assert!(ExportOptions::default().redact);
    let parsed: ExportOptions = serde_json::from_str("{}").unwrap();
    assert!(parsed.redact && parsed.notes.is_empty());
}

#[test]
fn redacted_plan_shares_do_not_copy_the_original_title_into_the_file() {
    let plan = crate::fixture_admission::parse_plan_fixture(
        r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100}}"#,
    )
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let title = "Observed `SELECT 'customer-marker'`";
    let safe = ExportOptions::default();
    let raw = ExportOptions { redact: false, ..Default::default() };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let redacted =
            export_plan_in(view.wire(), title, format, &safe, EXPORTED_AT, crate::plan_io::scope(&roster)).unwrap();
        assert!(!redacted.name.contains("customer-marker"), "{}", redacted.name);
        assert!(!redacted.contents.contains("customer-marker"));
        let unredacted =
            export_plan_in(view.wire(), title, format, &raw, EXPORTED_AT, crate::plan_io::scope(&roster)).unwrap();
        assert!(unredacted.name.contains("customer-marker"));
        assert!(unredacted.contents.contains("customer-marker"));
    }
}

#[test]
fn redacted_comparison_labels_do_not_carry_sql_literals_into_file_names() {
    let plan =
        crate::fixture_admission::parse_plan_fixture(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#)
            .unwrap();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let export = |format, options: &ExportOptions| {
        export_diff_in(
            (view.wire(), "Baseline `SELECT 'customer-marker'`"),
            (view.wire(), "Current"),
            CompareCatalogs::default(),
            format,
            options,
            EXPORTED_AT,
            crate::plan_io::scope(&roster),
        )
        .unwrap()
    };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let safe = export(format, &ExportOptions::default());
        assert!(!safe.name.contains("customer-marker"));
        assert!(!safe.contents.contains("customer-marker"));
        let raw = export(format, &ExportOptions { redact: false, ..Default::default() });
        assert!(raw.name.contains("customer-marker"));
        assert!(raw.contents.contains("customer-marker"));
    }
}

#[test]
fn redacted_file_names_are_fixed_even_when_labels_survive_masking() {
    let plan = crate::fixture_admission::parse_plan_fixture(
        r#"{"query_block":{"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1}}}"#,
    )
    .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let raw = ExportOptions { redact: false, ..Default::default() };
    let safe = ExportOptions::default();
    for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md"), (ExportFormat::Native, "json")]
    {
        for title in [r#"Observed SELECT "sample-marker" / café \ notes"#, "'sample-marker'", "…"] {
            assert_eq!(
                export_plan_in(view.wire(), title, format, &safe, EXPORTED_AT, crate::plan_io::scope(&roster))
                    .unwrap()
                    .name,
                format!("plan.{ext}")
            );
            assert_eq!(
                export_plan_in(view.wire(), title, format, &raw, EXPORTED_AT, crate::plan_io::scope(&roster))
                    .unwrap()
                    .name,
                format!("{}.{ext}", file_stem(title))
            );
        }
    }
    for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
        let export = |a, b, options| {
            export_diff_in(
                (view.wire(), a),
                (view.wire(), b),
                CompareCatalogs::default(),
                format,
                options,
                EXPORTED_AT,
                crate::plan_io::scope(&roster),
            )
            .unwrap()
            .name
        };
        assert_eq!(export("", "", &safe), format!("compare.{ext}"));
        let a = r#"Observed SELECT "sample-before" / café"#;
        let b = r#"Observed SELECT "sample-after" \ été"#;
        assert_eq!(export(a, b, &safe), format!("compare.{ext}"));
        assert_eq!(export(a, b, &raw), format!("{}.{ext}", file_stem(&format!("compare {a} {b}"))));
    }
}

#[test]
fn scoped_unredacted_comparison_exports_cannot_render_a_detached_diff() {
    let sqlite = crate::fixture_admission::parse_plan_fixture("QUERY PLAN\n`--SCAN orders").unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
    let view = PlanView::resolve(&sqlite, &roster).unwrap();
    let showplan = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1" /></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let before = crate::fixture_admission::parse_plan_fixture(showplan).unwrap();
    let after = crate::fixture_admission::parse_plan_fixture(&showplan.replace("Table Scan", "Hash Match")).unwrap();
    let third_pair =
        crate::fixture_admission::fixture_plan_diff(&before, "Excluded baseline", &after, "Excluded alternative");
    let third_wire = serde_json::to_string(&third_pair).unwrap();
    assert!(third_wire.contains("Hash Match"), "{third_wire}");
    assert!(roster.admit_value(&before).is_err());
    assert!(roster.admit_value(&after).is_err());
    let options = ExportOptions { redact: false, ..Default::default() };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let file = export_diff_in(
            (view.wire(), "Before"),
            (view.wire(), "After"),
            CompareCatalogs::default(),
            format,
            &options,
            EXPORTED_AT,
            crate::plan_io::scope(&roster),
        )
        .unwrap();
        let extension = if format == ExportFormat::Markdown { "md" } else { "html" };
        assert_eq!(file.name, format!("compare-before-after.{extension}"));
        assert_eq!(file.format, format);
        assert!(file.contents.contains("orders"));
        assert!(!file.contents.contains("Hash Match"), "{}", file.contents);
    }
}
