use super::fixture::row;
use super::*;
use crate::query_store::options::OptionNature;
use crate::row::{Val, integer, replace};

#[test]
fn all_native_layouts_keep_exact_values_distinct_from_absent_settings_and_layout_facts() {
    for (waits, policy, available) in [(false, false, 15), (true, false, 17), (false, true, 19), (true, true, 21)] {
        let row = row(waits, policy);
        let layout = crate::query_store::reads::layout::NativeLayout::decode(&row).unwrap();
        assert_eq!(layout.waits, waits);
        assert_eq!(layout.edition, 3);
        let values = crate::catalog::reads::settings::query_store_options(&row).unwrap();
        let settings = values.iter().filter(|value| fields().any(|(field, _)| field == value.name)).collect::<Vec<_>>();
        assert_eq!(settings.len(), 21);
        assert_eq!(settings.iter().filter(|value| value.value.is_some()).count(), available);
        assert!(settings.iter().all(|value| value.default_value().is_none() && value.native_is_default.is_none()));
        let get = |name| values.iter().find(|value| value.name == name).unwrap();
        assert_eq!(get("current_storage_size_mb").value.as_deref(), Some("9007199254740993"));
        assert_eq!(get("current_storage_size_mb").nature, OptionNature::Measurement);
        assert_eq!(get("readonly_reason").value.as_deref(), Some("65544"));
        assert_eq!(get("readonly_reason").nature, OptionNature::State);
        assert_eq!(get("max_plans_per_query").value.as_deref(), Some("0"));
        assert_eq!(get("max_plans_per_query").nature, OptionNature::Configuration);
        assert_eq!(values.len(), fields().count());
        assert!(values.iter().all(|value| !matches!(value.name.as_str(), "engine_edition" | "metadata_visibility")));
        assert_eq!(get("wait_stats_capture_mode").value.is_none(), !waits);
        assert_eq!(get("capture_policy_execution_count").value.is_none(), !policy);
        assert_eq!(integer(&row, "actual_state").unwrap(), 1);
        if !waits {
            assert!(get("wait_stats_capture_mode").application().is_none());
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
        crate::query_store::reads::layout::NativeLayout::decode(&row).unwrap().mode,
        crate::query_store::QueryStoreReadMode::ReadCaptureSecondary
    );
    let values = crate::catalog::reads::settings::query_store_options(&row).unwrap();
    for name in ["desired_state", "actual_state"] {
        assert_eq!(values.iter().find(|value| value.name == name).unwrap().value.as_deref(), Some("4"));
    }
    for name in ["readonly_reason", "max_storage_size_mb"] {
        let value = values.iter().find(|value| value.name == name).unwrap();
        assert_eq!(value.value, None);
        assert_eq!(value.default_value(), None);
        assert!(value.application().is_none());
    }
}
