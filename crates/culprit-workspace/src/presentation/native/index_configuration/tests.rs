use super::*;
use crate::capture_fixtures::index_configuration::IndexConfigurationCase;
use crate::capture_fixtures::index_configuration::index_configuration_evidence;
use crate::presentation::waits::wire::index_configuration::value as public_json;
use culprit_core::telemetry::*;
fn report(case: IndexConfigurationCase) -> IndexConfigurationReport {
    let (description, records) = index_configuration_evidence(case);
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
fn human_configuration_uses_original_canonical_states_and_separate_partition_values() {
    for case in IndexConfigurationCase::ALL {
        let report = report(case);
        let text = index_configuration(&report);
        assert!(text.contains(report.title.as_str()));
        assert!(text.contains(&report.summary));
        assert!(text.contains(&report.qualification));
        for entry in report.entries.iter().take(ENTRY_LIMIT) {
            for field in &entry.fields {
                assert!(text.contains(&field.text));
            }
            for partition in entry.partitions.iter().take(PARTITION_LIMIT) {
                assert!(text.contains(&partition.partition_id));
            }
        }
        for limitation in &report.limitations {
            assert!(text.contains(limitation));
        }
    }
}
#[test]
fn human_native_names_and_future_descriptions_are_bounded_escaped_text() {
    let mut report = report(IndexConfigurationCase::UnknownCode);
    report.entries[0].parent_schema = "schema\n\u{1b}[31m".into();
    report.entries[0].parent_name = "界".repeat(2000);
    report.entries[0].partitions[0].fields[1].text = "<native>\n\u{1b}[31m".into();
    let before = serde_json::to_value(&report).unwrap();
    let text = index_configuration(&report);
    assert!(text.contains("schema\\n\\u{1b}[31m"));
    assert!(text.contains("<native>\\n\\u{1b}[31m"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains(&report.entries[0].parent_name));
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

#[test]
fn public_json_bounds_entries_and_excludes_private_source_identity() {
    let mut report = report(IndexConfigurationCase::Partial);
    report.entries = vec![report.entries[0].clone(); 10];
    let before = serde_json::to_value(&report).unwrap();
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let compact = public_json(&report, culprit_model::disclosure::SqlDisclosure::redacted(engine));
    assert_eq!(compact["returned_rows"], ENTRY_LIMIT);
    assert_eq!(compact["entries"][0]["returned_partitions"], PARTITION_LIMIT);
    assert_eq!(compact["entries"][0]["retained_partitions"], 64);
    assert_eq!(compact["entries"][0]["partitions_complete"], false);
    for private in ["observation_key", "manifest_sha256", "source_sha256", "epoch", "namespace"] {
        assert!(!compact.to_string().contains(private), "{private}");
    }
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}
