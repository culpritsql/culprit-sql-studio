use super::*;
use crate::{
    read::integer,
    resources::test_support::replace,
    value::{Rec, Val},
};
use culprit_core::engine_ids;
use culprit_core::telemetry::SettingNature;
use culprit_model::workload::StatementOrigin;

pub(crate) fn row(wait_capture: bool, capture_policy: bool) -> Rec {
    let layout = crate::telemetry::history_tests::options(3, false);
    let mut columns = layout
        .columns()
        .filter(|(name, _)| !fields().any(|(field, _)| field == *name))
        .map(|(name, value)| (name, value.clone()))
        .collect::<Vec<_>>();
    columns.extend([
        ("desired_state", Val::Int(2)),
        ("desired_state_desc", Val::Text("READ_WRITE".into())),
        ("actual_state", Val::Int(1)),
        ("actual_state_desc", Val::Text("READ_ONLY".into())),
        ("readonly_reason", Val::Int(65544)),
        ("current_storage_size_mb", Val::Int(9_007_199_254_740_993)),
        ("flush_interval_seconds", Val::Int(900)),
        ("interval_length_minutes", Val::Int(60)),
        ("max_storage_size_mb", Val::Int(2048)),
        ("stale_query_threshold_days", Val::Int(30)),
        ("max_plans_per_query", Val::Int(0)),
        ("query_capture_mode", Val::Int(2)),
        ("query_capture_mode_desc", Val::Text("AUTO".into())),
        ("size_based_cleanup_mode", Val::Int(1)),
        ("size_based_cleanup_mode_desc", Val::Text("AUTO".into())),
        ("wait_stats_capture_mode", if wait_capture { Val::Int(1) } else { Val::Null }),
        ("wait_stats_capture_mode_desc", if wait_capture { Val::Text("ON".into()) } else { Val::Null }),
        ("capture_policy_execution_count", if capture_policy { Val::Int(30) } else { Val::Null }),
        ("capture_policy_total_compile_cpu_time_ms", if capture_policy { Val::Int(1000) } else { Val::Null }),
        ("capture_policy_total_execution_cpu_time_ms", if capture_policy { Val::Int(100) } else { Val::Null }),
        ("capture_policy_stale_threshold_hours", if capture_policy { Val::Int(24) } else { Val::Null }),
    ]);
    replace(&Rec::of(&columns), &[("waits", Val::Int(i64::from(wait_capture)))])
}

#[test]
fn each_complete_dynamic_select_has_real_monitoring_provenance_before_literal_escaping() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let statements = std::cell::RefCell::new(Vec::new());
    let ordinary = options::query("", "", super::super::layout::columns!(), |statement| {
        let marked = crate::statement_origin::monitoring_batch(statement);
        statements.borrow_mut().push(marked.clone());
        marked
    });
    assert_eq!(ordinary, query("", ""));
    let native_flags = Rec::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    let statements = statements.into_inner();
    assert_eq!(statements.len(), 4);
    for inner in statements {
        assert!(ordinary.contains(&format!("N'{}'", inner.replace('\'', "''"))));
        let provenance = crate::statement_origin::read(&native_flags, Some(&inner));
        assert_eq!(provenance.origin, StatementOrigin::CulpritMonitoring);
        assert!(provenance.template_id.is_some());
        let comments = culprit_core::sql::block_comments_for_grammar(
            &inner,
            roster.require(&engine_ids::MSSQL).unwrap().grammar(),
        )
        .unwrap()
        .unwrap();
        assert!(comments.contains(&crate::statement_origin::MONITORING_QUERY_MARKER));
    }
    // The outer builder cannot grant inner ownership: quoted markers are not comments in the outer batch.
    assert_eq!(crate::statement_origin::read(&native_flags, Some(&ordinary)).origin, StatementOrigin::Culprit);
}

#[test]
fn all_native_layouts_keep_exact_values_distinct_from_absent_settings_and_layout_facts() {
    for (waits, policy, available) in [(false, false, 15), (true, false, 17), (false, true, 19), (true, true, 21)] {
        let row = row(waits, policy);
        let layout = super::super::layout::NativeLayout::decode(&row).unwrap();
        assert_eq!(layout.waits, waits);
        assert_eq!(layout.edition, 3);
        let values = crate::settings::query_store_options(&row).unwrap();
        let settings = values.iter().filter(|value| fields().any(|(field, _)| field == value.name)).collect::<Vec<_>>();
        assert_eq!(settings.len(), 21);
        assert_eq!(settings.iter().filter(|value| value.value.is_some()).count(), available);
        assert!(settings.iter().all(|value| value.default_value.is_none() && value.native_is_default.is_none()));
        let get = |name| values.iter().find(|value| value.name == name).unwrap();
        assert_eq!(get("current_storage_size_mb").value.as_deref(), Some("9007199254740993"));
        assert_eq!(get("current_storage_size_mb").nature, SettingNature::Measurement);
        assert_eq!(get("readonly_reason").value.as_deref(), Some("65544"));
        assert_eq!(get("readonly_reason").nature, SettingNature::State);
        assert_eq!(get("max_plans_per_query").value.as_deref(), Some("0"));
        assert_eq!(get("max_plans_per_query").nature, SettingNature::Configuration);
        assert_eq!(values.len(), fields().count());
        assert!(values.iter().all(|value| value.nature != SettingNature::Unknown));
        assert!(values.iter().all(|value| !matches!(value.name.as_str(), "engine_edition" | "metadata_visibility")));
        assert_eq!(get("wait_stats_capture_mode").value.is_none(), !waits);
        assert_eq!(get("capture_policy_execution_count").value.is_none(), !policy);
        assert_eq!(integer(&row, "actual_state").unwrap(), 1);
        if !waits {
            assert!(crate::settings::application(get("wait_stats_capture_mode")).is_none());
        }
    }
}

#[test]
fn secondary_capture_and_native_nulls_remain_original_values_without_state_or_default_inference() {
    let row = replace(
        &row(true, true),
        &[
            ("desired_state", Val::Int(4)),
            ("desired_state_desc", Val::Text("READ_CAPTURE_SECONDARY".into())),
            ("actual_state", Val::Int(4)),
            ("actual_state_desc", Val::Text("READ_CAPTURE_SECONDARY".into())),
            ("readonly_reason", Val::Null),
            ("max_storage_size_mb", Val::Null),
        ],
    );
    assert_eq!(
        super::super::layout::NativeLayout::decode(&row).unwrap().mode,
        super::super::mode::ReadMode::ReadCaptureSecondary
    );
    let values = crate::settings::query_store_options(&row).unwrap();
    for name in ["desired_state", "actual_state"] {
        assert_eq!(values.iter().find(|value| value.name == name).unwrap().value.as_deref(), Some("4"));
    }
    for name in ["readonly_reason", "max_storage_size_mb"] {
        let value = values.iter().find(|value| value.name == name).unwrap();
        assert_eq!(value.value, None);
        assert_eq!(value.default_value, None);
        assert!(crate::settings::application(value).is_none());
    }
}
