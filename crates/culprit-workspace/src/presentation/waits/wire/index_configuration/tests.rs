use super::*;
use crate::capture_fixtures::index_configuration::IndexConfigurationCase;
use crate::capture_fixtures::index_configuration::index_configuration_evidence;
use culprit_core::telemetry::*;
use culprit_model::disclosure::QueryAccess;

struct GrantedAccess;
impl QueryAccess for GrantedAccess {
    fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
        true
    }
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::at_publication(engine, &GrantedAccess)
}

fn report() -> IndexConfigurationReport {
    let (description, records) = index_configuration_evidence(IndexConfigurationCase::Partial);
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    let source = culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    };
    let observations = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_mssql::catalog::interpretation::CatalogOriginal::from_rows(
        &description,
        observations.iter().copied(),
        culprit_mssql::catalog::interpretation::CatalogSource::Archive(&source),
        true,
    )
    .and_then(culprit_mssql::catalog::interpretation::CatalogOriginal::configurations)
    .unwrap()
}
#[test]
fn compact_original_keeps_partition_scope_and_partiality_without_native_owner_or_receipt() {
    let report = report();
    let redacted = value(&report, redacted_policy());
    let granted = value(&report, granted_policy());
    for output in [&redacted, &granted] {
        assert_eq!(output["historical_context"], true);
        assert_eq!(output["source_state"], "partial");
        assert_eq!(output["entries"][0]["retained_partitions"], 64);
        assert_eq!(output["entries"][0]["returned_partitions"], PARTITION_LIMIT);
        assert_eq!(output["entries"][0]["partitions_complete"], false);
        assert_eq!(output["entries"][0]["partitions_limited"], true);
        assert_eq!(output["entries"][0]["partitions"][0]["partition_id"], report.entries[0].partitions[0].partition_id);
        assert_eq!(output["limitations"], json!(report.limitations));
        for private in ["observation_key", "manifest_sha256", "source_sha256", "namespace", "epoch", "login_time"] {
            assert!(!output.to_string().contains(private), "{private}");
        }
    }
    for output in [&redacted, &granted] {
        assert_eq!(output["entries"][0]["parent_name"], report.entries[0].parent_name);
    }
}
#[test]
fn compact_presentation_caps_do_not_mutate_original_or_infer_whole_index_state() {
    let mut report = report();
    report.entries = vec![report.entries[0].clone(); 10];
    report.entries[0].parent_name = "界".repeat(2000);
    let before = json!(&report);
    for policy in [redacted_policy(), granted_policy()] {
        let output = value(&report, policy);
        assert_eq!(output["returned_rows"], ENTRY_LIMIT);
        assert_eq!(output["entries_limited"], true);
        assert!(output["entries"][0]["parent_name"].as_str().unwrap().chars().count() <= 256);
    }
    assert_eq!(json!(report), before);
}
