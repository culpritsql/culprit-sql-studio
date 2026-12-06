use super::{
    BTreeMap, NativeIdentity, NativeRuntimePopulationCatalog, RuntimePopulation, RuntimePopulationCatalog,
    RuntimePopulationMembership,
};
use crate::i18n::Message;
use culprit_model::UtcInstant;

fn catalog() -> RuntimePopulationCatalog {
    RuntimePopulationCatalog {
        membership: crate::RuntimePopulationMembership::NativeCatalog,
        source: "native-statistics".into(),
        partitioned: true,
        requires_selection: true,
        populations: ["native-primary-group", "native-readable-group"]
            .into_iter()
            .map(|id| RuntimePopulation {
                identity: NativeIdentity::new(id),
                label: Message::from("Native source label"),
            })
            .collect(),
    }
}

#[test]
fn exact_native_population_identity_is_independent_of_label_and_native_role_history() {
    let mut source = catalog();
    let selected = source.populations[1].identity.clone();
    source.populations[1].label = Message::from("A later localized label");
    let properties =
        BTreeMap::from([(1, BTreeMap::from([("role_history".into(), "historical roles are not member IDs".into())]))]);
    assert!(source.contains(&selected));
    assert!(!source.contains(&selected.clone().qualified("unobserved", "role")));
    assert!(!source.contains(&NativeIdentity::new("A later localized label")));
    assert_eq!(
        serde_json::from_slice::<RuntimePopulationCatalog>(&serde_json::to_vec(&source).unwrap()).unwrap(),
        source
    );
    let native = NativeRuntimePopulationCatalog::from_catalog(&source, &properties).unwrap();
    assert!(native.is_valid());
    assert_eq!(native.populations[1].identity, selected);
    assert_eq!(native.populations[1].native_properties, properties[&1]);
    assert!(native.populations[0].native_properties.is_empty());
    assert!(!serde_json::to_string(&native).unwrap().contains("A later localized label"));
}

#[test]
fn sources_without_population_selection_reject_explicit_requests() {
    let mut options = crate::SnapshotOptions::default();
    assert!(options.require_default_workload_population().is_ok());
    options.workload_population = Some(NativeIdentity::new("17"));
    assert_eq!(options.require_default_workload_population().unwrap_err().code, crate::ErrorCode::Unsupported);
}

#[test]
fn observed_window_membership_is_positive_bounded_and_never_complete() {
    let mut observed = catalog();
    observed.membership = RuntimePopulationMembership::ObservedWindow {
        from: UtcInstant::parse("2026-11-17T06:00:00Z").unwrap(),
        until: UtcInstant::parse("2026-11-17T07:00:00Z").unwrap(),
    };
    assert!(observed.is_valid());
    assert!(observed.contains(&observed.populations[0].identity));
    assert!(!observed.has_complete_membership());
    assert!(
        !NativeRuntimePopulationCatalog::from_catalog(&observed, &BTreeMap::new()).unwrap().has_complete_membership()
    );
    assert!(!observed.contains(&NativeIdentity::new("an-unreturned-group")));
    assert!(observed.membership.matches_window(Some("2026-11-17T06:00:00Z"), Some("2026-11-17T07:00:00Z")));
    assert!(!observed.membership.matches_window(Some("2026-11-16T06:00:00Z"), Some("2026-11-16T07:00:00Z")));
    observed.populations.clear();
    observed.requires_selection = false;
    assert!(!observed.is_valid(), "no observed group is not healthy empty or complete membership");
}

#[test]
fn duplicate_unknown_and_oversized_population_metadata_cannot_authorize_a_selection() {
    let original = catalog();
    for invalid in ["duplicate", "empty identity", "unpartitioned alternatives"] {
        let mut source = original.clone();
        match invalid {
            "duplicate" => source.populations.push(source.populations[0].clone()),
            "empty identity" => source.populations[0].identity.id.clear(),
            _ => source.partitioned = false,
        }
        assert!(!source.is_valid(), "{invalid}");
        assert!(!source.contains(&original.populations[0].identity), "{invalid}");
    }
    let bad_value = BTreeMap::from([(0, BTreeMap::from([("native".into(), "x".repeat(16 * 1024 + 1))]))]);
    let bad_position = BTreeMap::from([(original.populations.len(), BTreeMap::new())]);
    assert!(NativeRuntimePopulationCatalog::from_catalog(&original, &bad_value).is_err());
    assert!(NativeRuntimePopulationCatalog::from_catalog(&original, &bad_position).is_err());
    let source = RuntimePopulationCatalog {
        membership: crate::RuntimePopulationMembership::NativeCatalog,
        source: "unpartitioned-native-statistics".into(),
        partitioned: false,
        requires_selection: false,
        populations: Vec::new(),
    };
    assert!(source.is_valid());
    assert!(!source.contains(&NativeIdentity::new("0")), "an unpartitioned layout never invents a native group");
}

#[test]
fn observed_window_reuses_strict_native_instants_and_retains_original_precision_and_offsets() {
    for (from, until) in [
        ("2026-11-17T06:00:00.0000001Z", "2026-11-17T06:00:00.0000002Z"),
        ("2026-11-17T06:00:00.000000001Z", "2026-11-17T06:00:00.000000002Z"),
        ("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00.000000001Z"),
        ("2026-11-17T06:00:00Z", "2026-11-17T06:00:01Z"),
    ] {
        let membership = RuntimePopulationMembership::ObservedWindow {
            from: UtcInstant::parse(from).unwrap(),
            until: UtcInstant::parse(until).unwrap(),
        };
        assert!(membership.is_valid(), "{from}..{until}");
        assert!(membership.matches_window(Some(from), Some(until)));
        let restored: RuntimePopulationMembership =
            serde_json::from_value(serde_json::to_value(&membership).unwrap()).unwrap();
        assert_eq!(restored, membership, "validation never normalizes the original source bounds");
    }
    for (from, until) in [
        ("2026-11-17T06:00:00.0000000001Z", "2026-11-17T06:00:01Z"),
        ("2026-11-17T06:00:00Z", "2026-11-17T06:00:00.1000000001Z"),
        ("2026-11-17T08:00:00+02:00", "2026-11-17T06:00:00Z"),
        ("2026-11-17T08:00:00+01:00", "2026-11-17T06:00:00Z"),
    ] {
        let serialized = serde_json::json!({"kind": "observed-window", "from": from, "until": until});
        let Ok(membership) = serde_json::from_value::<RuntimePopulationMembership>(serialized) else { continue };
        assert!(!membership.is_valid(), "{from}..{until}");
        assert!(!membership.matches_window(Some(from), Some(until)));
    }
}
