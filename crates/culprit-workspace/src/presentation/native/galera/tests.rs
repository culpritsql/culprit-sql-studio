use super::member_replication;
use crate::capture_fixtures::galera::GaleraCase;
use crate::capture_fixtures::galera::galera_evidence;
use crate::presentation::waits::wire::member_replication::value as public_json;
use culprit_model::disclosure::SqlDisclosure;
use culprit_mysql_knowledge::replication_reports::galera::GaleraReport;

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    SqlDisclosure::redacted(engine)
}
fn report(case: GaleraCase) -> GaleraReport {
    let (source, records) = galera_evidence(case);
    let rows = records
        .iter()
        .map(|r| {
            let culprit_core::telemetry::TelemetryRecord::Operational(row) = r else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_core::analysis::galera::explain(culprit_core::analysis::galera::GaleraEvidence {
        source: &source,
        observations: &rows,
        read_complete: true,
    })
    .unwrap()
}
#[test]
fn canonical_member_state_exact_wide_totals_queues_and_next_steps_are_bounded_without_native_proof_payloads() {
    let report = report(GaleraCase::Queued);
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
    assert_eq!(value["native_rows"], 1);
    assert_eq!(
        value["entries"][0]["groups"][1]["fields"][0]["value"],
        culprit_model::format::digits("9007199254740993".into())
    );
    for private in [
        "aaaaaaaa-0000-4000-8000-000000000001",
        "bbbbbbbb-0000-4000-8000-000000000002",
        "private-galera-process-canary",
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
        GaleraCase::Zero,
        GaleraCase::NativeNulls,
        GaleraCase::Denied,
        GaleraCase::MissingVariable,
        GaleraCase::Partial,
        GaleraCase::Disabled,
    ] {
        let report = report(case);
        for outcome in &report.sources {
            if let Some(reason) = &outcome.reason {
                assert!(reason.source().is_some(), "Galera source reason must be catalog-backed ({case:?})");
            }
        }
        let value = public_json(report.public_view(), redacted_policy());
        assert_eq!(value["sources"], serde_json::to_value(&report.sources).unwrap());
        assert_eq!(value["read_complete"], true);
        assert_eq!(value["native_rows"], report.native_rows.unwrap());
        if case == GaleraCase::Zero {
            assert_eq!(value["entries"][0]["groups"][0]["fields"][0]["value"], "0");
        }
        if case == GaleraCase::NativeNulls {
            assert!(value["entries"][0]["groups"][0]["fields"][0]["value"].is_null());
        }
        if case == GaleraCase::Disabled {
            assert!(value["entries"].as_array().unwrap().is_empty());
        }
    }
}

#[test]
fn native_component_text_is_escaped_without_mutating_the_original_derived_report() {
    let mut report = report(GaleraCase::Queued);
    let field = report.entries[0].fields.iter_mut().find(|field| field.key == "wsrep_cluster_status").unwrap();
    field.value = Some("component\n\u{1b}[31m🌿".into());
    let original = serde_json::to_value(&report).unwrap();
    let text = member_replication(report.public_view());
    assert!(!text.contains("component\n"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("component\\n"));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}

#[test]
fn shared_output_projects_only_declared_fields_and_keeps_native_group_order() {
    use culprit_check_kit::replication::ReplicationField;

    let mut report = report(GaleraCase::Queued);
    let entry = &mut report.entries[0];
    let unknown = ReplicationField {
        key: "unregistered".into(),
        label: "Unregistered native field".into(),
        value: Some("private-field-canary".into()),
    };
    entry.fields.push(unknown.clone());
    entry.groups[0].fields.push(unknown);
    let value = public_json(report.public_view(), redacted_policy());
    let fields = value["entries"][0]["fields"].as_array().unwrap();
    let keys = fields.iter().map(|field| field["key"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(
        keys,
        [
            "wsrep_ready",
            "wsrep_connected",
            "wsrep_cluster_status",
            "wsrep_local_state",
            "wsrep_local_state_comment",
            "wsrep_cluster_size",
        ]
    );
    let queues = value["entries"][0]["groups"][0]["fields"].as_array().unwrap();
    assert_eq!(queues.len(), 2);
    assert_eq!(queues[0]["key"], "wsrep_local_recv_queue");
    assert_eq!(queues[1]["key"], "wsrep_local_send_queue");
    assert!(!value.to_string().contains("private-field-canary"));
    assert!(!member_replication(report.public_view()).contains("private-field-canary"));
}
