//! The SDK compares existing supplied native bodies, without credentials, a recovery read or application execution.

use super::*;
use crate::fixture_admission::{admit_plan, fixture_roster};
use culprit_model::plan::PlanKind;
use culprit_model::t;
use culprit_plans::CompareCatalogs;
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_workspace::{
    Workspace,
    export::{ExportFormat, ExportOptions},
};

fn pair() -> (Plan, Plan) {
    (
        parse_plan(include_str!("../../../engines/mssql/provider/tests/data/scalar-reuse/lookup.sqlplan")).unwrap(),
        parse_plan(include_str!("../../../engines/mssql/provider/tests/data/scalar-reuse/scan.sqlplan")).unwrap(),
    )
}

fn observed(diff: &culprit_plans::PlanDiff) -> bool {
    diff.scenarios.iter().any(|scenario| {
        scenario.detail.as_deref().is_some_and(|detail| detail.contains(&t!("core.plan_compare.scalar_reuse.limit")))
    })
}

fn assert_private_values_absent(text: &str) {
    for private in ["314159", "271828", "ParameterCompiledValue", "ParameterRuntimeValue", "ShowPlanXML"] {
        assert!(!text.contains(private), "{private}");
    }
}

#[test]
fn different_native_statistics_refresh_context_keeps_only_same_input_observed_work_with_its_limits() {
    let (a, b) = pair();
    let with_statistics = |plan: &Plan, at: &str| {
        let raw = plan.raw.as_deref().unwrap();
        let marker = "<QueryPlan>";
        assert!(raw.contains(marker));
        let metadata = format!(
            r#"<OptimizerStatsUsage><StatisticsInfo Database="[app]" Schema="[dbo]" Table="[rows]" Statistics="[ix_bucket]" LastUpdate="{at}" ModificationCount="0" SamplingPercent="100"/></OptimizerStatsUsage>"#
        );
        parse_plan(&raw.replacen(marker, &format!("{marker}{metadata}"), 1)).unwrap()
    };
    let a = with_statistics(&a, "2020-01-01T11:00:00.003");
    let b = with_statistics(&b, "2020-01-01T12:00:00.003");
    let original_a = a.raw.clone();
    let original_b = b.raw.clone();
    let comparison = culprit_workspace::plan_io::compare(
        (admit_plan(&a).wire(), "Original"),
        (admit_plan(&b).wire(), "After statistics"),
        CompareCatalogs::default(),
        fixture_roster(),
    )
    .unwrap();
    assert!(observed(&comparison));
    let scenario = comparison
        .scenarios
        .iter()
        .find(|scenario| {
            scenario
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains(&t!("core.plan_compare.scalar_reuse.limit")))
        })
        .unwrap();
    assert_eq!((scenario.a, scenario.b), (Some(3), Some(5)));
    let expected = format!(
        "{} {}",
        t!(
            "core.plan_compare.scalar_reuse.detail",
            reused = "Original",
            scan = "After statistics",
            executions = culprit_model::format::count(10_000.0),
            lookup_reads = culprit_model::format::count(30_000.0),
            scan_reads = culprit_model::format::count(2_000.0)
        ),
        t!("core.plan_compare.scalar_reuse.limit")
    );
    assert_eq!(scenario.detail.as_deref(), Some(expected.as_str()));
    assert_private_values_absent(&serde_json::to_string(&comparison).unwrap());
    assert_eq!(a.raw, original_a);
    assert_eq!(b.raw, original_b);
}

#[test]
fn sdk_json_and_human_exports_preserve_the_native_same_input_comparison_without_literals() {
    let (a, b) = pair();
    let original_a = a.raw.clone();
    let cached_scan =
        parse_plan(&b.raw.as_ref().unwrap().replacen("RetrievedFromCache=\"false\"", "RetrievedFromCache=\"true\"", 1))
            .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    for b in [b, cached_scan] {
        let original_b = b.raw.clone();
        let comparison = workspace
            .diff_plans_in(
                workspace.plan_view(&a).unwrap(),
                "Reused",
                workspace.plan_view(&b).unwrap(),
                "Scan",
                [None; 2],
            )
            .unwrap();
        assert!(observed(&comparison));
        assert_private_values_absent(&serde_json::to_string(&comparison).unwrap());
        let title = t!("core.plan_compare.scalar_reuse.title", reused = "Reused", scan = "Scan");
        for text in [
            crate::fixture_admission::fixture_diff_file(
                (&a, "Reused"),
                (&b, "Scan"),
                ExportFormat::Html,
                &ExportOptions::default(),
                "2026-01-01 00:00 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_diff_file(
                (&a, "Reused"),
                (&b, "Scan"),
                ExportFormat::Markdown,
                &ExportOptions::default(),
                "2026-01-01 00:00 UTC",
            )
            .unwrap()
            .contents,
        ] {
            assert!(text.contains(&title));
            assert!(text.contains(&t!("core.plan_compare.scalar_reuse.limit")));
            assert_private_values_absent(&text);
        }
        assert_eq!(b.raw, original_b);
    }
    assert_eq!(a.raw, original_a, "comparison cannot rewrite the original native payload it authenticates");
}

#[test]
fn sdk_equal_compiled_inputs_preserve_only_measured_work_and_qualified_guidance_through_private_exports() {
    let (lookup, scan) = pair();
    let equal = parse_plan(&lookup.raw.as_ref().unwrap().replacen(
        "ParameterCompiledValue=\"(271828)\"",
        "ParameterCompiledValue=\"(314159)\"",
        1,
    ))
    .unwrap();
    assert_eq!(equal.facts().parameter_context.as_ref().unwrap().parameters[0].integer_values_equal, Some(true));
    let original = equal.raw.clone();
    let directory = tempfile::tempdir().unwrap();
    let workspace =
        Workspace::open_in(directory.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let comparison = workspace
        .diff_plans_in(
            workspace.plan_view(&equal).unwrap(),
            "Lookup",
            workspace.plan_view(&scan).unwrap(),
            "Scan",
            [None; 2],
        )
        .unwrap();
    assert!(observed(&comparison));
    let scenario = comparison
        .scenarios
        .iter()
        .find(|scenario| {
            scenario
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains(&t!("core.plan_compare.scalar_reuse.equal_compile_input")))
        })
        .unwrap();
    assert_eq!((scenario.a, scenario.b), (Some(3), Some(5)));
    let expected_detail = format!(
        "{} {} {} {}",
        t!(
            "core.plan_compare.scalar_reuse.detail",
            reused = "Lookup",
            scan = "Scan",
            executions = culprit_model::format::count(10_000.0),
            lookup_reads = culprit_model::format::count(30_000.0),
            scan_reads = culprit_model::format::count(2_000.0)
        ),
        t!("core.plan_compare.scalar_reuse.equal_compile_input"),
        t!("core.plan_compare.scalar_reuse.limit"),
        t!("core.plan_compare.scalar_reuse.equal_investigation")
    );
    assert_eq!(scenario.detail.as_deref(), Some(expected_detail.as_str()));
    let json = serde_json::to_string(&comparison).unwrap();
    let restored: culprit_plans::PlanDiff = serde_json::from_str(&json).unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), serde_json::to_value(&comparison).unwrap());
    assert_private_values_absent(&json);
    for text in [
        crate::fixture_admission::fixture_diff_file(
            (&equal, "Lookup"),
            (&scan, "Scan"),
            ExportFormat::Html,
            &ExportOptions::default(),
            "2026-01-01 00:00 UTC",
        )
        .unwrap()
        .contents,
        crate::fixture_admission::fixture_diff_file(
            (&equal, "Lookup"),
            (&scan, "Scan"),
            ExportFormat::Markdown,
            &ExportOptions::default(),
            "2026-01-01 00:00 UTC",
        )
        .unwrap()
        .contents,
    ] {
        assert!(text.contains(&t!("core.plan_compare.scalar_reuse.title", reused = "Lookup", scan = "Scan")));
        assert!(text.contains(&t!("core.plan_compare.scalar_reuse.equal_compile_input")));
        assert!(text.contains(&t!("core.plan_compare.scalar_reuse.equal_investigation")));
        assert_private_values_absent(&text);
    }
    assert_eq!(equal.raw, original, "native comparison and export cannot rewrite the original input evidence");
}

#[test]
fn imported_json_flags_redaction_and_edited_runtime_cannot_supply_the_missing_native_pair() {
    let (a, b) = pair();
    let mut json = serde_json::to_value(&a).unwrap();
    json["raw"] = serde_json::Value::Null;
    json["runtime_input_relation"] = "same".into();
    let detached = serde_json::from_value::<Plan>(json).unwrap();
    let mut edited = a.clone();
    edited
        .edit_portable(|plan_fields| {
            plan_fields.root.children[0].children[1].runtime.as_mut().unwrap().logical_reads = Some(300_000.0);
            Ok(())
        })
        .unwrap();
    for unavailable in [
        detached,
        culprit_core::analysis::plan_presentation::redact_plan_in(crate::fixture_admission::admit_plan(&a)).unwrap(),
        edited,
    ] {
        let comparison = culprit_workspace::plan_io::compare(
            (admit_plan(&unavailable).wire(), "Reused"),
            (admit_plan(&b).wire(), "Scan"),
            CompareCatalogs::default(),
            fixture_roster(),
        )
        .unwrap();
        assert!(!observed(&comparison));
        assert!(!comparison.headlines.is_empty(), "ordinary plan comparison remains available");
        assert_private_values_absent(&serde_json::to_string(&comparison).unwrap());
    }
}

#[test]
fn estimated_and_other_engine_plans_keep_the_ordinary_comparison_without_a_scalar_reuse_verdict() {
    let (a, b) = pair();
    let mut estimated = a.clone();
    estimated
        .edit_portable(|plan_fields| {
            plan_fields.kind = PlanKind::Estimated;
            Ok(())
        })
        .unwrap();
    assert!(!observed(
        &culprit_workspace::plan_io::compare(
            (admit_plan(&estimated).wire(), "Estimated"),
            (admit_plan(&b).wire(), "Actual"),
            CompareCatalogs::default(),
            fixture_roster()
        )
        .unwrap()
    ));
    let other_a = parse_plan(&fixture("pg-index.json")).unwrap();
    let other_b = parse_plan(&fixture("pg-seqscan.json")).unwrap();
    let actual = culprit_workspace::plan_io::compare(
        (admit_plan(&other_a).wire(), "A"),
        (admit_plan(&other_b).wire(), "B"),
        CompareCatalogs::default(),
        fixture_roster(),
    )
    .unwrap();
    assert!(!observed(&actual));
    assert!(actual.comparable);
    assert!(!actual.same_shape);
    assert_eq!((actual.cost_a, actual.cost_b), (Some(15.52), Some(53_813.63)));
    assert!(actual.changes.iter().any(|change| change.kind == ChangeKind::Access));
}
