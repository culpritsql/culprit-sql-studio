use super::member_replication;
use crate::capture_fixtures::group_replication::GroupReplicationCase;
use crate::capture_fixtures::group_replication::group_replication_evidence;
use crate::presentation::waits::wire::member_replication::value as public_json;
use culprit_model::disclosure::SqlDisclosure;
use culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport;

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    SqlDisclosure::redacted(engine)
}
fn report(case: GroupReplicationCase) -> GroupReplicationReport {
    let (source, records) = group_replication_evidence(case);
    let rows = records
        .iter()
        .map(|r| {
            let culprit_core::telemetry::TelemetryRecord::Operational(row) = r else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::group_replication::explain(
        culprit_core::analysis::group_replication::GroupReplicationEvidence {
            source: &source,
            observations: &rows,
            read_complete: true,
        },
    )
    .unwrap()
}
#[test]
fn canonical_member_state_exact_wide_totals_queues_and_next_steps_are_bounded_without_native_proof_payloads() {
    let report = report(GroupReplicationCase::Queued);
    let text = member_replication(report.public_view());
    assert!(text.contains(report.title.as_str()));
    assert!(text.contains(report.entries[0].explanation.as_str()));
    assert!(text.contains(&culprit_model::format::digits("9007199254740993".into())));
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(text.contains("2020-01-01T00:00:00Z"));
    assert!(text.chars().count() < 8192);
    let value = public_json(report.public_view(), redacted_policy());
    assert_eq!(value["native_rows"], 2);
    assert_eq!(
        value["entries"][0]["groups"][1]["fields"][0]["value"],
        culprit_model::format::digits("9007199254740993".into())
    );
    for private in [
        "aaaaaaaa-0000-4000-8000-000000000001",
        "bbbbbbbb-0000-4000-8000-000000000002",
        "private-observer-process-canary",
        "manifest_sha256",
        "qualifiers",
        "view-original",
    ] {
        assert!(!text.contains(private));
        assert!(!value.to_string().contains(private));
    }
}
#[test]
fn independent_denied_partial_native_null_and_zero_remain_distinct_in_canonical_cli_projection() {
    for case in [
        GroupReplicationCase::OnlineZero,
        GroupReplicationCase::NativeNulls,
        GroupReplicationCase::StatisticsDenied,
        GroupReplicationCase::MembersDenied,
        GroupReplicationCase::Partial,
        GroupReplicationCase::Disabled,
    ] {
        let report = report(case);
        for outcome in &report.sources {
            if let Some(reason) = &outcome.reason {
                assert!(reason.source().is_some(), "Group Replication source reason must be catalog-backed ({case:?})");
            }
        }
        let value = public_json(report.public_view(), redacted_policy());
        assert_eq!(value["sources"], serde_json::to_value(&report.sources).unwrap());
        assert_eq!(value["read_complete"], true);
        assert_eq!(value["native_rows"], report.native_rows.unwrap());
        if case == GroupReplicationCase::OnlineZero {
            assert_eq!(value["entries"][0]["groups"][0]["fields"][0]["value"], "0");
        }
        if case == GroupReplicationCase::NativeNulls {
            assert!(value["entries"][0]["groups"][0]["fields"][0]["value"].is_null());
        }
        if case == GroupReplicationCase::Disabled {
            assert!(value["entries"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn shared_output_uses_independent_clocks_and_withholds_member_fields_in_any_position() {
    use culprit_check_kit::replication::ReplicationField;

    let mut report = report(GroupReplicationCase::Queued);
    let entry = &mut report.entries[0];
    let private = ReplicationField {
        key: "member_id".into(),
        label: "Private member".into(),
        value: Some("private-member-canary".into()),
    };
    entry.fields.push(private.clone());
    entry.groups[0].fields.push(private);
    let value = public_json(report.public_view(), redacted_policy());
    let fields = value["entries"][0]["fields"].as_array().unwrap();
    let keys = fields.iter().map(|field| field["key"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(keys, ["state", "role", "version", "member_observed_at", "statistics_observed_at"]);
    assert_eq!(fields[3]["value"], "2020-01-01T00:00:00.4Z");
    assert_eq!(fields[4]["value"], "2020-01-01T00:00:00.5Z");
    assert_eq!(value["original_read_bounds"]["until"], "2020-01-01T00:00:01Z");
    let text = member_replication(report.public_view());
    for hidden in ["private-member-canary", "2020-01-01T00:00:00.4Z", "2020-01-01T00:00:00.5Z"] {
        assert!(!text.contains(hidden));
    }
    assert!(text.contains("2020-01-01T00:00:01Z"));
    assert!(!value.to_string().contains("private-member-canary"));
}
