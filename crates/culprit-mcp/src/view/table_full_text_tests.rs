use super::*;
use culprit_mssql::{
    catalog::{
        interpretation::scan::{CatalogScan, Table},
        projection::MssqlTableExt,
    },
    own_reports::MssqlReport,
};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use culprit_workspace::reports::fixtures::ReportFixture;

fn full_text_index(enabled: bool, change_tracking: Option<&str>) -> Value {
    json!({
        "availability":MssqlCatalogAvailability::Available,
        "index":{
            "unique_index_id":1,
            "catalog_id":2,
            "enabled":enabled,
            "change_tracking":change_tracking,
            "last_crawl_completed":true
        }
    })
}

#[test]
fn single_table_schema_projects_original_native_catalog_values_and_never_a_stale_derived_summary() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let table = &mut report.snapshot.tables[0];
    table.native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
    table.own_mut::<MssqlTableExt>().unwrap().full_text = serde_json::from_value(full_text_index(false, None)).unwrap();
    let name = format!("{}.{}", table.schema, table.name);
    let retained = table.native.clone();
    let first_table = &report.snapshot.tables[0];
    let expected = CatalogScan { engine: &report.snapshot.server.engine, sources: &report.snapshot.sources }
        .full_text(
            first_table.own::<MssqlTableExt>().into_iter().map(|native| Table::from((&first_table.base, native))),
        )
        .unwrap()
        .unwrap();
    let mut stale = expected.clone();
    stale.entries[0].summary = "STALE_FULL_TEXT_MUST_NOT_RENDER".into();
    report.put_engine_fixture(MssqlReport::TableFullText(Box::new(stale)));
    let output = super::table(&report, &name).unwrap();
    assert_eq!(output["full_text"]["summary"], expected.entries[0].summary);
    assert_eq!(output["full_text"]["qualification"], expected.entries[0].qualification);
    assert!(!output.to_string().contains("STALE_FULL_TEXT_MUST_NOT_RENDER"));
    report.snapshot.tables[0].native = None;
    assert!(super::table(&report, &name).unwrap().get("full_text").is_none());
    report.snapshot.tables[0].native = retained;
    report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(super::table(&report, &name).is_err());
    report.snapshot.server.engine = culprit_portable_roster::engine_ids::MSSQL;
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Unavailable;
    assert!(super::table(&report, &name).is_err());
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Partial;
    let partial = super::table(&report, &name).unwrap();
    assert_eq!(partial["full_text"]["source_state"], "partial");
    assert!(
        partial["full_text"]["limitations"]
            .as_array()
            .unwrap()
            .contains(&json!(culprit_model::t!("view.table_full_text.limit.partial")))
    );
}

#[test]
fn selected_table_storage_configuration_preserves_native_nulls_scope_and_unavailable_refusal() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    for (memory_optimized, durability, description) in [
        (Some(false), Some(0), Some("SCHEMA_AND_DATA")),
        (Some(true), Some(1), Some("SCHEMA_ONLY")),
        (None, None, None),
    ] {
        let selected = &mut report.snapshot.tables[0];
        selected.native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
        selected.own_mut::<MssqlTableExt>().unwrap().storage_configuration = serde_json::from_value(json!({
            "memory_optimized":memory_optimized,
            "durability":durability,
            "durability_desc": description,
        }))
        .unwrap();
        let name = selected.qualified();
        let value = super::table(&report, &name).unwrap();
        assert_eq!(value["storage_configuration"]["memory_optimized"], json!(memory_optimized));
        assert_eq!(value["storage_configuration"]["durability"], json!(durability));
        assert_eq!(value["storage_configuration"]["durability_desc"], json!(description));
        assert_eq!(
            value["storage_configuration"]["qualification"],
            culprit_model::t!("view.table_storage.qualification")
        );
    }
    report.snapshot.tables[0].own_mut::<MssqlTableExt>().unwrap().full_text = None;
    let name = report.snapshot.tables[0].qualified();
    let source = report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap();
    source.state = culprit_model::coverage::SourceState::Partial;
    let partial = super::table(&report, &name).unwrap();
    assert_eq!(partial["storage_configuration"]["source_state"], "partial");
    assert_eq!(
        partial["storage_configuration"]["source_qualification"],
        culprit_model::t!("view.table_catalog.partial")
    );
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Unavailable;
    assert!(super::table(&report, &name).unwrap().get("storage_configuration").is_none());
    report.snapshot.sources.retain(|source| source.source != culprit_model::coverage::sources::TABLES);
    let unknown = super::table(&report, &name).unwrap();
    assert_eq!(unknown["storage_configuration"]["source_state"], Value::Null);
    assert_eq!(
        unknown["storage_configuration"]["source_qualification"],
        culprit_model::t!("view.table_catalog.unknown_source")
    );
    report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(super::table(&report, &name).is_err(), "a catalog of another engine");
}

#[test]
fn storage_configuration_is_selected_by_its_original_table_and_invalid_native_pairs_are_withheld() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let table = &mut report.snapshot.tables[0];
    let name = table.qualified();
    table.native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
    table.own_mut::<MssqlTableExt>().unwrap().storage_configuration = serde_json::from_value(json!({
        "memory_optimized":true,
        "durability":1,
        "durability_desc":"SCHEMA_ONLY",
    }))
    .unwrap();
    let mut other = table.clone();
    other.name = "IndependentTable".into();
    other.native = None;
    let other_name = other.qualified();
    report.snapshot.tables.push(other);
    assert!(super::table(&report, &name).unwrap().get("storage_configuration").is_some());
    assert!(super::table(&report, &other_name).unwrap().get("storage_configuration").is_none());
    report.snapshot.tables[0]
        .own_mut::<MssqlTableExt>()
        .unwrap()
        .storage_configuration
        .as_mut()
        .unwrap()
        .durability_desc = Some("SCHEMA_AND_DATA".into());
    assert!(super::table(&report, &name).unwrap().get("storage_configuration").is_none());
}

#[test]
fn selected_table_cdc_enrollment_keeps_unknown_and_partial_catalogs_distinct_from_job_health() {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let name = report.snapshot.tables[0].qualified();
    for tracked in [Some(true), Some(false), None] {
        report.snapshot.tables[0].native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
        report.snapshot.tables[0].own_mut::<MssqlTableExt>().unwrap().tracked_by_cdc = tracked;
        let output = super::table(&report, &name).unwrap();
        assert_eq!(output["change_data_capture"]["tracked_by_cdc"], json!(tracked));
        assert_eq!(output["change_data_capture"]["qualification"], culprit_model::t!("view.table_cdc.qualification"));
    }
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Partial;
    let partial = super::table(&report, &name).unwrap();
    assert_eq!(partial["change_data_capture"]["source_state"], "partial");
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Unavailable;
    assert!(super::table(&report, &name).unwrap().get("change_data_capture").is_none());
    report.snapshot.sources.retain(|source| source.source != culprit_model::coverage::sources::TABLES);
    assert_eq!(super::table(&report, &name).unwrap()["change_data_capture"]["source_state"], Value::Null);
    report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(super::table(&report, &name).is_err(), "a catalog of another engine");
}

#[test]
fn table_full_text_withholds_engine_source_reason_on_stats_and_keeps_it_on_query() {
    const CANARY: &str = "CANARY_SQL_SERVER_FT_REASON_9812";
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let table = &mut report.snapshot.tables[0];
    table.native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
    table.own_mut::<MssqlTableExt>().unwrap().full_text =
        serde_json::from_value(full_text_index(true, Some("automatic"))).unwrap();
    let name = format!("{}.{}", table.schema, table.name);
    let source = report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap();
    source.state = culprit_model::coverage::SourceState::Partial;
    source.reason = Some(culprit_model::LocalizedText::engine(CANARY));

    let granted = super::table_for(&report, &name, AgentAccess::Query).unwrap();
    assert_eq!(granted["full_text"]["source_reason"], CANARY);

    let stats = super::table_for(&report, &name, AgentAccess::Stats).unwrap();
    assert!(stats["full_text"]["source_reason"].is_null(), "Stats leaked source_reason: {stats}");
    assert!(!stats.to_string().contains(CANARY), "Stats leaked full_text engine reason: {stats}");
}
