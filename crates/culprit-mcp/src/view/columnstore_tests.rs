use super::*;
use culprit_mssql::catalog::projection::MssqlIndexExt;

fn configuration(report: &Report) -> Result<Option<Value>> {
    let roster = culprit_portable_roster::builtin_roster();
    let source = culprit_workspace::resolve_report(report, &roster)?;
    let snapshot = source.snapshot();
    let catalog = snapshot.native_catalog(SqlDisclosure::redacted(snapshot.engine()));
    Ok(catalog.index(0)?.columnstore_configuration)
}

fn fixture() -> Report {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let target = &mut report.snapshot.indexes[0];
    let configuration = json!({
        "table":{"database_id":7,"object_id":100,"created_without_offset":"2026-11-10T07:00:00.123"},
        "index_id":1,"schema":target.schema,"table_name":target.table,"name":target.name,
        "table_modified_without_offset":"2026-11-10T07:01:00.123",
        "compression_delay_availability":"available","compression_delay_minutes":null,
        "column_store_order_availability":"available","data_clustering_availability":"unsupported",
        "columns":[
            {"index_column_id":1,"column_id":1,"name":"id","column_store_order_ordinal":1,"data_clustering_ordinal":null},
            {"index_column_id":2,"column_id":2,"name":"payload","column_store_order_ordinal":0,"data_clustering_ordinal":null}
        ]
    });
    target.native = Some(culprit_core::NativeIndexFacts::Mssql(Default::default()));
    target.own_mut::<MssqlIndexExt>().unwrap().columnstore = serde_json::from_value(configuration).unwrap();
    report
}

#[test]
fn selected_index_json_keeps_native_null_zero_availability_and_bounded_exact_counts() {
    let mut report = fixture();
    let index = &mut report.snapshot.indexes[0];
    let metadata = index.own_mut::<MssqlIndexExt>().unwrap().columnstore.as_mut().unwrap();
    for id in 3..=20 {
        let mut column = metadata.columns[1].clone();
        column.index_column_id = id;
        column.column_id = id;
        column.name = format!("column_{id}");
        metadata.columns.push(column);
    }
    let selected = configuration(&report).unwrap().unwrap();
    assert_eq!(selected["compression_delay_availability"], "available");
    assert!(selected["compression_delay_minutes"].is_null());
    assert_eq!(selected["columns"][1]["column_store_order_ordinal"], 0);
    assert_eq!(selected["data_clustering_availability"], "unsupported");
    assert_eq!(selected["columns_total"], 20);
    assert_eq!(selected["columns_shown"], 16);
    assert_eq!(selected["columns"].as_array().unwrap().len(), 16);
    assert_eq!(selected["native_table"]["object_id"], 100);
    assert_eq!(selected["native_index_id"], 1);
    let name = format!("{}.{}", report.snapshot.indexes[0].schema, report.snapshot.indexes[0].table);
    let output = crate::view::table(&report, &name).unwrap();
    let displayed = output["indexes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|index| index["name"] == report.snapshot.indexes[0].name)
        .unwrap();
    assert_eq!(displayed["columnstore_configuration"], selected);
}

#[test]
fn unavailable_source_changed_index_or_malformed_metadata_cannot_gain_a_disclosure() {
    for case in ["unavailable", "name", "owner", "ordinal"] {
        let mut report = fixture();
        match case {
            "unavailable" => {
                report
                    .snapshot
                    .sources
                    .iter_mut()
                    .find(|source| source.source == culprit_model::coverage::sources::INDEXES)
                    .unwrap()
                    .state = culprit_model::coverage::SourceState::Unavailable
            }
            "name" => report.snapshot.indexes[0].name = "other-index".into(),
            "owner" => {
                report.snapshot.indexes[0]
                    .own_mut::<MssqlIndexExt>()
                    .unwrap()
                    .columnstore
                    .as_mut()
                    .unwrap()
                    .table
                    .object_id = 0
            }
            "ordinal" => {
                report.snapshot.indexes[0].own_mut::<MssqlIndexExt>().unwrap().columnstore.as_mut().unwrap().columns
                    [1]
                .column_store_order_ordinal = Some(1)
            }
            _ => unreachable!(),
        }
        assert!(configuration(&report).unwrap().is_none(), "{case}");
    }
}

#[test]
fn a_foreign_publication_owner_refuses_the_original_catalog() {
    let report = fixture();
    let roster = culprit_portable_roster::builtin_roster();
    let foreign = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let index = &report.snapshot.indexes[0];
    let name = format!("{}.{}", index.schema, index.table);
    let policy = test_policy(foreign, AgentAccess::Query);
    let source = culprit_workspace::resolve_report(&report, &roster).unwrap();
    for wanted in [None, Some(name.as_str())] {
        let error = schema(&source, wanted, &foreign.id(), policy).unwrap_err();
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    }
}

#[test]
fn a_foreign_index_owner_is_an_admission_error_not_a_missing_configuration() {
    let mut report = fixture();
    report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(configuration(&report).is_err());
}

#[test]
fn the_catalog_can_only_project_rows_from_its_own_snapshot() {
    let report = fixture();
    let roster = culprit_portable_roster::builtin_roster();
    let source = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let snapshot = source.snapshot();
    let catalog = snapshot.native_catalog(SqlDisclosure::redacted(snapshot.engine()));
    assert!(catalog.table(report.snapshot.tables.len()).is_err());
    assert!(catalog.index(report.snapshot.indexes.len()).is_err());
}

#[test]
fn one_native_owner_lookup_covers_all_fields_and_indexes_of_the_selected_table() {
    let report = fixture();
    let roster = culprit_portable_roster::builtin_roster();
    let source = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let owner = source.snapshot().engine();
    let index = &report.snapshot.indexes[0];
    let name = format!("{}.{}", index.schema, index.table);
    let policy = test_policy(owner, AgentAccess::Query);
    // The publication policy walks all owners, including the native workload. Measure catalog work separately.
    let (published, _, policy_lookups) =
        culprit_model::lookup_observer::observe(|| records::published(&source, policy));
    assert!(published.is_ok());
    for (wanted, expected) in [(None, 0), (Some(name.as_str()), 1)] {
        let (output, roster_lookups, native_lookups) =
            culprit_model::lookup_observer::observe(|| schema(&source, wanted, &owner.id(), policy));
        let value = output.unwrap();
        if wanted.is_some() {
            assert!(!value["indexes"].as_array().unwrap().is_empty());
        }
        assert_eq!((roster_lookups, native_lookups), (0, policy_lookups + expected));
    }
}

#[test]
fn the_table_list_limit_never_narrows_name_resolution() {
    let mut report = fixture();
    let mut template = report.snapshot.tables[0].clone();
    template.native = None;
    report.snapshot.tables = (0..=300)
        .map(|id| {
            let mut table = template.clone();
            table.base.schema = if id == 300 { "archive" } else { "dbo" }.into();
            table.base.name = if id == 0 || id == 300 { "orders".into() } else { format!("table_{id}") };
            table.base.total_bytes = Some(f64::from(301 - id));
            table
        })
        .collect();
    let roster = culprit_portable_roster::builtin_roster();
    let source = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let owner = source.snapshot().engine();
    let policy = test_policy(owner, AgentAccess::Query);
    let list = schema(&source, None, &owner.id(), policy).unwrap();
    let tables = list["tables"].as_array().unwrap();
    assert_eq!(list["tables_total"], 301);
    assert_eq!(tables.len(), 300);
    assert_eq!(tables[0]["table"], "dbo.orders");
    assert_eq!(tables[299]["table"], "dbo.table_299");
    let ambiguous = schema(&source, Some("orders"), &owner.id(), policy).unwrap_err();
    assert!(ambiguous.message.contains("dbo.orders"));
    assert!(ambiguous.message.contains("archive.orders"));
    let detail = schema(&source, Some("archive.orders"), &owner.id(), policy).unwrap();
    assert_eq!(detail["table"], "archive.orders");
}
