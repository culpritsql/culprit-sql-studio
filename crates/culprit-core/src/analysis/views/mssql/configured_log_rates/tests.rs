use crate::analysis::labelled::explain_scan;
use culprit_model::{DatabaseIdentity, message};
use culprit_mssql::test_support::log_rates::{limits, read};
use culprit_mssql_portable::capture::LabelledSection;

#[test]
fn outer_namespace_uses_shared_incarnation_comparison_and_keeps_unknown_display_qualified() {
    let original = read();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.server.database = "app".into();
    snapshot.bind_identity(original.context.target.database().unwrap().clone());
    snapshot.pressure.get_or_insert_with(Default::default).native.configured_log_rates =
        Some(Box::new(original.clone()));
    assert!(explain_scan(LabelledSection::ConfiguredLogRates, &snapshot).unwrap().is_some());
    let mut alias =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "app", "FIXTURE.INVALID.", 1433, None);
    alias.incarnation = original.context.target.database().unwrap().incarnation.clone();
    snapshot.bind_identity(alias);
    assert!(
        explain_scan(LabelledSection::ConfiguredLogRates, &snapshot).unwrap().is_some(),
        "the shared identity policy normalizes endpoint spelling"
    );
    let mut another_endpoint = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "app",
        "another-native-route.invalid",
        1433,
        None,
    );
    another_endpoint.incarnation = original.context.target.database().unwrap().incarnation.clone();
    snapshot.bind_identity(another_endpoint);
    assert!(
        explain_scan(LabelledSection::ConfiguredLogRates, &snapshot).is_err(),
        "a matching incarnation does not override a foreign endpoint"
    );
    let mut foreign = original.context.target.database().unwrap().clone();
    foreign.incarnation = Some("recreated-native-database".into());
    snapshot.bind_identity(foreign);
    assert!(explain_scan(LabelledSection::ConfiguredLogRates, &snapshot).is_err());
    let mut unknown = original.context.target.database().unwrap().clone();
    unknown.incarnation = None;
    snapshot.bind_identity(unknown);
    let report = explain_scan(LabelledSection::ConfiguredLogRates, &snapshot).unwrap().unwrap();
    assert_eq!(limits(&report)[0].as_deref(), Some("9007199254740993"));
    assert!(report.header.limitations.contains(&message!("view.observations.limit.namespace").into()));
}
