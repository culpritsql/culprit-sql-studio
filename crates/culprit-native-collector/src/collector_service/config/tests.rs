use super::*;
use crate::collector::delivery::journal::MAX_IMMUTABLE_BYTES;
use culprit_evidence::delivery::contract::MAX_RANGE_BYTES;

const EXAMPLE: &str = include_str!("../../../../../deploy/collector/config.example.json");
const MANIFEST: &str = include_str!("../../../../../deploy/collector/kubernetes.yaml");
const CHART: &str = include_str!("../../../../../deploy/helm/culprit-collector/values.yaml");

const STATEFUL_SET: &str = include_str!("../../../../../deploy/helm/culprit-collector/templates/statefulset.yaml");

/// The one value that a YAML file gives this name.
fn value<'a>(yaml: &'a str, name: &str) -> &'a str {
    let values: Vec<_> = yaml.lines().filter_map(|line| line.trim().strip_prefix(name)?.strip_prefix(": ")).collect();
    let [value] = values[..] else { panic!("{name} has the values {values:?}") };
    value
}

#[test]
fn the_shipped_files_hold_as_many_captures_as_the_library_and_agree_with_each_other() {
    let example: CollectorConfig = serde_json::from_str(EXAMPLE).unwrap();
    assert_eq!(example.limits, OutboxLimits::default());

    let example: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
    for section in [&example["limits"], &example["monitoring"]["budget"]] {
        let section = section.as_object().unwrap();
        assert!(!section.is_empty());
        for (name, shipped) in section {
            assert_eq!(value(CHART, name), shipped.to_string(), "{name}");
        }
    }
}

/// A start that is refused has nowhere else to say why, because its state directory can't be used.
#[test]
fn a_pod_shows_the_error_that_ended_its_collector() {
    for file in [MANIFEST, STATEFUL_SET] {
        assert_eq!(value(file, "terminationMessagePolicy"), "FallbackToLogsOnError");
    }
}

#[test]
fn the_shipped_volume_holds_a_full_outbox_and_everything_beside_it() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let limits = OutboxLimits::default();
    // The journal's own file can take twice the limit beside the captures. Every small file takes whole blocks.
    let outbox = 3 * limits.max_bytes + u64::from(limits.max_captures) * 16 * 4096;
    // Archive, delivery and schedule. Half of each is kept for changes.
    let journals = 3 * 2 * MAX_IMMUTABLE_BYTES;
    let needed = outbox + journals + MAX_RANGE_BYTES;
    for volume in [value(CHART, "size"), value(MANIFEST, "storage")] {
        let shipped: u64 = volume.strip_suffix("Gi").unwrap().parse().unwrap();
        assert!(needed < shipped * GIB, "{volume} is too small for {needed} bytes");
    }
}
