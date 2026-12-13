use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case;
use crate::presentation::waits::wire::managed_instance_resources::value as public_json;
use crate::reports::fixtures::ReportFixture;
use culprit_model::disclosure::SqlDisclosure;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    crate::presentation::waits::wire::granted_policy_for(engine)
}
fn report(case: ManagedInstanceResourceCase) -> ManagedInstanceResourceReport {
    let (source, rows) = managed_instance_resource_case(case);
    let rows = rows
        .into_iter()
        .map(|row| match row {
            culprit_core::telemetry::TelemetryRecord::ResourceSample(
                culprit_core::telemetry::ResourceSampleRecord::ManagedInstance(row),
            ) => *row,
            _ => panic!(),
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::managed_instance_resources::explain(
        culprit_core::analysis::managed_instance_resources::ManagedInstanceResourceEvidence {
            source: &source,
            observations: &rows,
            read_complete: true,
        },
    )
    .unwrap()
}
#[test]
fn markdown_scan_fences_the_instance_intervals_and_native_labels() {
    let mut history = report(ManagedInstanceResourceCase::Complete);
    history.intervals[0].fields[0].label = "memory ``` limit".into();
    crate::presentation::native::assert_markdown_scan_section(managed_instance_resources(&history), "````", |scan| {
        scan.put_native_fixture(culprit_core::NativeDetail::ManagedInstanceResources(Box::new(history)));
    });
}

#[test]
fn native_interval_cli_keeps_qualified_wide_totals_null_unavailable_and_no_current_scope() {
    for case in ManagedInstanceResourceCase::ALL {
        let report = report(case);
        let output = managed_instance_resources(&report);
        let compact = public_json(&report, granted_policy());
        assert!(output.contains(report.title.as_str()));
        assert_eq!(compact["scope"], "shared-instance-history");
        assert_eq!(compact["source_state"], serde_json::to_value(report.source_state).unwrap());
        if case == ManagedInstanceResourceCase::Complete {
            assert!(output.contains("9007199254740993"));
            assert!(output.contains("9007199254740992.25"));
            assert!(output.contains(&report.investigation));
            assert!(output.contains(&report.verify));
        }
        if matches!(case, ManagedInstanceResourceCase::Denied | ManagedInstanceResourceCase::Unsupported) {
            assert!(compact["native_rows"].is_null());
            assert!(compact["intervals"].as_array().unwrap().is_empty());
        }
        for secret in [
            "private-current-machine",
            "private-current-instance",
            "private-current-process",
            "manifest_sha256",
            "payload_sha256",
        ] {
            assert!(!output.contains(secret));
            assert!(!compact.to_string().contains(secret));
        }
    }
}
#[test]
fn terminal_native_labels_and_compact_intervals_are_bounded_escaped_and_leave_original_json_unchanged() {
    let mut report = report(ManagedInstanceResourceCase::Complete);
    report.intervals[0].fields[8].value = Some("line\n\u{1b}[31m🌿<script>".repeat(300));
    report.intervals.extend(report.intervals.clone());
    report.intervals.extend(report.intervals.clone());
    let original = serde_json::to_value(&report).unwrap();
    let output = managed_instance_resources(&report);
    let compact = public_json(&report, granted_policy());
    assert_eq!(compact["intervals"].as_array().unwrap().len(), 3);
    assert!(!output.contains('\u{1b}'));
    assert!(!output.contains("line\n"));
    assert!(output.contains("\\n"));
    assert!(!output.contains('�'));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
    let unavailable = culprit_mssql::resources::managed_instance::report::unavailable(&culprit_model::message!(
        "view.mi_resources.sharing_withheld"
    ));
    let value = public_json(&unavailable, granted_policy());
    assert!(value["native_rows"].is_null());
    assert!(value["recorded_rows"].is_null());
    assert!(value["observed_at"].is_null());
}
