use super::*;
const EXPORTED_AT: &str = "2026-11-22 12:30 UTC";

#[test]
fn plan_policy_saved_flavor_label_matrix() {
    let mut plan = crate::parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
    for engine in Engine::ALL {
        plan.engine = engine;
        let roster = culprit_core::Roster::new([engine]).unwrap();
        let policy = roster.require(&engine).unwrap().plan_policy();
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
                let expected = if engine == Engine::Mysql && recognizes { "MariaDB" } else { engine.label() };
                assert_eq!(plan_engine_label(&plan), expected, "{engine} {flavor:?} {version:?}");
                assert_eq!(plan_engine_label_for(&plan, Some(policy)), expected, "{engine} {flavor:?} {version:?}");
            }
        }
    }
}

#[test]
fn scoped_plan_and_diff_exports_keep_the_same_bytes() {
    let roster = culprit_core::builtin_roster();
    let before = crate::parse_plan(
        r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100,"Filter":"(status = 'open'::text)"}}"#,
    )
    .unwrap();
    let after = crate::parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
    let before_view = PlanView::resolve(&before, &roster).unwrap();
    let after_view = PlanView::resolve(&after, &roster).unwrap();
    let diff = crate::compare_plans(&before, "Before", &after, "After", &crate::CompareContext::default());
    let comparison =
        DiffExport { before: &before, after: &after, difference: &diff, before_name: "Before", after_name: "After" };
    for redact in [true, false] {
        let options = ExportOptions { redact, notes: Vec::new() };
        for format in [ExportFormat::Markdown, ExportFormat::Html, ExportFormat::Native] {
            let raw = export_plan(&before, "Before", format, &options, EXPORTED_AT).unwrap();
            let scoped = export_plan_in(before_view, "Before", format, &options, EXPORTED_AT).unwrap();
            assert_eq!((scoped.name, scoped.contents, scoped.format), (raw.name, raw.contents, raw.format));
        }
        for format in [ExportFormat::Markdown, ExportFormat::Html] {
            let raw = export_diff(&comparison, format, &options, EXPORTED_AT).unwrap();
            let scoped = export_diff_in(
                (before_view, "Before"),
                (after_view, "After"),
                crate::CompareCatalogs::default(),
                format,
                &options,
                EXPORTED_AT,
                &roster,
            )
            .unwrap();
            assert_eq!((scoped.name, scoped.contents, scoped.format), (raw.name, raw.contents, raw.format));
        }
    }
}

#[test]
fn scoped_share_and_redacted_exports_keep_the_parent_output_of_a_mixed_plan() {
    use culprit_core::{Roster, engines::EngineRefusal, signals::DocdbMetrics};

    let mut before = crate::parse_plan(
        r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100,"Filter":"(status = 'open'::text)"}}]"#,
    )
    .unwrap();
    before.root.facts_mut().docdb = Some(DocdbMetrics { read_requests: Some(0.0), ..DocdbMetrics::default() });
    let after = crate::parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
    let postgres = Roster::new([Engine::Postgres]).unwrap();
    assert!(matches!(
        PlanView::resolve(&before, &postgres).err(),
        Some(EngineRefusal::UnknownEngine { tag }) if tag.as_ref() == "yugabyte"
    ));
    let full = culprit_core::builtin_roster();
    let before_view = PlanView::resolve(&before, &full).unwrap();
    let after_view = PlanView::resolve(&after, &full).unwrap();
    let difference = crate::compare::compare_redacted(&before, "Before", &after, "After");
    let scoped_difference = crate::compare::compare_redacted_in(before_view, "Before", after_view, "After");
    assert_eq!(serde_json::to_vec(&scoped_difference).unwrap(), serde_json::to_vec(&difference).unwrap());
    let redacted = crate::redact_plan_in(before_view);
    assert_eq!(serde_json::to_vec(&redacted).unwrap(), serde_json::to_vec(&crate::redact_plan(&before)).unwrap());
    assert!(redacted.root.facts.docdb.is_some());
    let comparison = DiffExport {
        before: &before,
        after: &after,
        difference: &difference,
        before_name: "Before",
        after_name: "After",
    };
    for format in [ExportFormat::Markdown, ExportFormat::Html] {
        let options = ExportOptions::default();
        let saved = export_plan(&before, "Before", format, &options, EXPORTED_AT).unwrap();
        let scoped = export_plan_in(before_view, "Before", format, &options, EXPORTED_AT).unwrap();
        assert_eq!((scoped.name, scoped.contents), (saved.name, saved.contents));
        let saved = export_diff(&comparison, format, &options, EXPORTED_AT).unwrap();
        let scoped = export_diff_in(
            (before_view, "Before"),
            (after_view, "After"),
            crate::CompareCatalogs::default(),
            format,
            &options,
            EXPORTED_AT,
            &full,
        )
        .unwrap();
        assert_eq!((scoped.name, scoped.contents), (saved.name, saved.contents));
    }

    let leaf = before.root.clone();
    for _ in 1..160 {
        let mut parent = leaf.clone();
        parent.children = vec![before.root];
        before.root = parent;
    }
    assert_eq!(before.depth(), 160);
    assert_eq!(PlanView::resolve(&before, &full).err(), Some(EngineRefusal::DepthLimit));
    assert_eq!(PlanView::resolve(&before, &postgres).err(), Some(EngineRefusal::DepthLimit));
}

#[test]
fn landing_two_pin_standalone_share_export_uses_only_the_plan() {
    let plan = crate::parse_plan(
        r#"[{"Plan":{"Node Type":"Index Scan","Relation Name":"items","Plan Rows":1,"Total Cost":0.001}}]"#,
    )
    .unwrap();
    let markdown = plan_markdown(&plan, "Items", &ExportOptions::default(), EXPORTED_AT);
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
        serde_json::to_value(culprit_core::PlanFacts::default()).unwrap(),
        serde_json::to_value(culprit_core::PlanNodeFacts::default()).unwrap(),
    );
    let mut plan: Plan = serde_json::from_value(serde_json::json!({
        "engine": "postgres", "kind": "estimated", "statement": null, "total_cost": 1.0, "warnings": [],
        "index_hints": [], "props": {}, "facts": plan_facts, "raw": "[{\"Plan\": {}}]",
        "root": {"id": 0, "op": "Seq Scan", "kind": "scan", "detail": null, "object": "orders", "index": null,
            "seek_predicate": null, "predicate": "(status = 'open'::text)", "est_rows": 1.0, "est_executions": 1.0,
            "act_rows": null, "act_executions": null, "rows_read": null, "table_rows": null, "subtree_cost": 1.0,
            "self_cost": 1.0, "act_time_ms": null, "warnings": [], "props": {}, "facts": node_facts, "children": []}
    }))
    .unwrap();
    assert_eq!(native_extension(&plan), "json");
    plan.raw = Some("Seq Scan on orders  (cost=0.00..1.00 rows=1 width=4)".into());
    assert_eq!(native_extension(&plan), "txt");
    plan.raw = Some("<ShowPlanXML/>".into());
    assert_eq!(native_extension(&plan), "sqlplan");
    plan.raw = None;
    assert!(plan_native(&plan, &ExportOptions::default()).is_none());
}

#[test]
fn redaction_is_on_unless_asked() {
    assert!(ExportOptions::default().redact);
    let parsed: ExportOptions = serde_json::from_str("{}").unwrap();
    assert!(parsed.redact && parsed.notes.is_empty());
}

#[test]
fn redacted_plan_shares_do_not_copy_the_original_title_into_the_file() {
    let plan = crate::parse_plan(
        r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100}}"#,
    )
    .unwrap();
    let roster = culprit_core::builtin_roster();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let title = "Observed `SELECT 'customer-marker'`";
    let safe = ExportOptions::default();
    let raw = ExportOptions { redact: false, ..Default::default() };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let scoped = export_plan_in(view, title, format, &safe, EXPORTED_AT).unwrap();
        let saved = export_plan(&plan, title, format, &safe, EXPORTED_AT).unwrap();
        for redacted in [scoped, saved] {
            assert!(!redacted.name.contains("customer-marker"), "{}", redacted.name);
            assert!(!redacted.contents.contains("customer-marker"));
        }
        let unredacted = export_plan_in(view, title, format, &raw, EXPORTED_AT).unwrap();
        assert!(unredacted.name.contains("customer-marker"));
        assert!(unredacted.contents.contains("customer-marker"));
    }
}

#[test]
fn redacted_comparison_labels_do_not_carry_sql_literals_into_file_names() {
    let plan = crate::parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
    let difference = crate::plan_diff(&plan, &plan);
    let comparison = DiffExport {
        before: &plan,
        after: &plan,
        difference: &difference,
        before_name: "Baseline `SELECT 'customer-marker'`",
        after_name: "Current",
    };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let safe = export_diff(&comparison, format, &ExportOptions::default(), EXPORTED_AT).unwrap();
        assert!(!safe.name.contains("customer-marker"));
        assert!(!safe.contents.contains("customer-marker"));
        let raw = ExportOptions { redact: false, ..Default::default() };
        let raw = export_diff(&comparison, format, &raw, EXPORTED_AT).unwrap();
        assert!(raw.name.contains("customer-marker"));
        assert!(raw.contents.contains("customer-marker"));
    }
}

#[test]
fn redacted_file_names_are_fixed_even_when_labels_survive_masking() {
    let plan = crate::parse_plan(
        r#"{"query_block":{"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":1}}}"#,
    )
    .unwrap();
    let roster = culprit_core::builtin_roster();
    let view = PlanView::resolve(&plan, &roster).unwrap();
    let raw = ExportOptions { redact: false, ..Default::default() };
    let safe = ExportOptions::default();
    for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md"), (ExportFormat::Native, "json")]
    {
        for title in [r#"Observed SELECT "sample-marker" / café \ notes"#, "'sample-marker'", "…"] {
            assert_eq!(export_plan_in(view, title, format, &safe, EXPORTED_AT).unwrap().name, format!("plan.{ext}"));
            assert_eq!(
                export_plan_in(view, title, format, &raw, EXPORTED_AT).unwrap().name,
                format!("{}.{ext}", file_stem(title))
            );
        }
    }
    for (format, ext) in [(ExportFormat::Html, "html"), (ExportFormat::Markdown, "md")] {
        let difference = crate::plan_diff(&plan, &plan);
        let export = |a, b, options| {
            let comparison =
                DiffExport { before: &plan, after: &plan, difference: &difference, before_name: a, after_name: b };
            export_diff(&comparison, format, options, EXPORTED_AT).unwrap().name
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
    let sqlite = crate::parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
    let roster = culprit_core::Roster::new([culprit_core::Engine::Sqlite]).unwrap();
    let view = PlanView::resolve(&sqlite, &roster).unwrap();
    let admitted = crate::plan_diff_named(&sqlite, "Before", &sqlite, "After");
    let expected = DiffExport {
        before: &sqlite,
        after: &sqlite,
        difference: &admitted,
        before_name: "Before",
        after_name: "After",
    };
    let showplan = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1" /></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let before = crate::parse_plan(showplan).unwrap();
    let after = crate::parse_plan(&showplan.replace("Table Scan", "Hash Match")).unwrap();
    let third_pair = crate::plan_diff_named(&before, "Excluded baseline", &after, "Excluded alternative");
    let third_wire = serde_json::to_string(&third_pair).unwrap();
    assert!(third_wire.contains("Hash Match"), "{third_wire}");
    assert!(roster.admit_value(&before).is_err());
    assert!(roster.admit_value(&after).is_err());
    let options = ExportOptions { redact: false, ..Default::default() };
    for format in [ExportFormat::Html, ExportFormat::Markdown] {
        let file = export_diff_in(
            (view, "Before"),
            (view, "After"),
            crate::CompareCatalogs::default(),
            format,
            &options,
            EXPORTED_AT,
            &roster,
        )
        .unwrap();
        let correct = export_diff(&expected, format, &options, EXPORTED_AT).unwrap();
        assert_eq!(file.contents, correct.contents);
        assert!(file.contents.contains("orders"));
        assert!(!file.contents.contains("Hash Match"), "{}", file.contents);
    }
}
