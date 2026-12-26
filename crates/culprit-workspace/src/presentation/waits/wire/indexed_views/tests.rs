use super::*;
use crate::capture_fixtures::indexed_views::IndexedViewsCase;
use crate::capture_fixtures::indexed_views::indexed_views_evidence;
use crate::reports::mssql::IndexedViewsReport;
use culprit_core::telemetry::*;
fn report(case: IndexedViewsCase) -> IndexedViewsReport {
    let (description, records) = indexed_views_evidence(case);
    let coverage = &description.observation.snapshot().unwrap().sources[0];
    let source = culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    };
    let rows = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!() };
            row
        })
        .collect::<Vec<_>>();
    culprit_mssql::catalog::interpretation::CatalogOriginal::from_rows(
        &description,
        rows.iter().copied(),
        culprit_mssql::catalog::interpretation::CatalogSource::Archive(&source),
        true,
    )
    .and_then(culprit_mssql::catalog::interpretation::CatalogOriginal::indexed_views)
    .unwrap()
}

fn granted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    super::super::granted_policy_for(engine)
}

fn redacted_policy() -> SqlDisclosure {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    SqlDisclosure::redacted(engine)
}

#[test]
fn bounded_projection_keeps_original_native_counts_scope_usage_and_partial_absence() {
    for case in IndexedViewsCase::ALL {
        let report = report(case);
        let output = value(&report, granted_policy());
        assert_eq!(output["historical_context"], true);
        assert_eq!(output["native_index_rows"], json!(report.native_index_rows));
        assert_eq!(output["source"], json!(report.source));
        assert_eq!(output["limitations"], json!(report.limitations));
        assert_eq!(output["qualification"], report.qualification);
        if case == IndexedViewsCase::Present {
            assert_eq!(output["returned_entries"], 2);
            assert_eq!(output["entries"][0]["configuration"]["parent_kind"], "indexed-view");
        }
        for private in ["observation_key", "manifest_sha256", "source_sha256", "namespace", "epoch"] {
            assert!(!output.to_string().contains(private), "{private}");
        }
    }
}
#[test]
fn native_presentation_caps_preserve_the_raw_original_and_never_supply_current_scope() {
    let mut report = report(IndexedViewsCase::Present);
    report.entries[0].parent_name = "界".repeat(2000);
    report.entries = vec![report.entries[0].clone(); 10];
    let original = json!(&report);
    let output = value(&report, granted_policy());
    assert_eq!(output["returned_entries"], ENTRY_LIMIT);
    assert_eq!(output["entries_limited"], true);
    assert!(output["entries"][0]["parent_name"].as_str().unwrap().chars().count() <= 256);
    assert_eq!(json!(report), original);
}

#[test]
fn shared_indexed_views_name_their_objects_and_columns() {
    let mut report = report(IndexedViewsCase::Present);
    report.entries[0].parent_schema = "canary_view_schema".into();
    report.entries[0].parent_name = "canary_view_name".into();
    report.entries[0].index_name = "canary_view_idx".into();
    report.entries[0].columns[0].name = "canary_view_col".into();
    let output = value(&report, redacted_policy());
    assert_eq!(output["native_index_rows"], json!(report.native_index_rows));
    assert_eq!(output["returned_entries"], 2);
    assert_eq!(output["entries"][0]["configuration"]["parent_kind"], "indexed-view");
    let encoded = output.to_string();
    for name in ["canary_view_schema", "canary_view_name", "canary_view_idx", "canary_view_col"] {
        assert!(encoded.contains(name), "redacted indexed_views hides `{name}`");
    }
}
