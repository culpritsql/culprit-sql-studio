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
                &diff,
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
        let scoped =
            export_diff_in((before_view, "Before"), (after_view, "After"), &difference, format, &options, EXPORTED_AT)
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
