use super::*;
use crate::catalog::indexes::MssqlIndexUsage;
use culprit_mssql_portable::plan::MssqlCatalogIndexColumn;

fn native_index() -> MssqlIndexSnapshot {
    let table = MssqlObjectIdentity {
        database_id: 7,
        object_id: 100,
        created_without_offset: "2026-11-10T07:00:00.123".into(),
    };
    let modified = "2026-11-10T07:01:00.123".to_string();
    let columns = (1..=2)
        .map(|id| MssqlCatalogIndexColumn {
            index_column_id: id,
            column_id: id,
            name: format!("column_{id}"),
            key_ordinal: 0,
            descending: false,
            included: true,
        })
        .collect::<Vec<_>>();
    let configuration = MssqlColumnstoreConfiguration {
        table: table.clone(),
        index_id: 1,
        schema: "dbo".into(),
        table_name: "events".into(),
        name: "cci_events".into(),
        table_modified_without_offset: modified.clone(),
        compression_delay_availability: MssqlCatalogAvailability::Available,
        compression_delay_minutes: None,
        column_store_order_availability: MssqlCatalogAvailability::Available,
        data_clustering_availability: MssqlCatalogAvailability::Unsupported,
        columns: columns
            .iter()
            .map(|column| MssqlColumnstoreColumn {
                index_column_id: column.index_column_id,
                column_id: column.column_id,
                name: column.name.clone(),
                column_store_order_ordinal: Some(if column.column_id == 1 { 1 } else { 0 }),
                data_clustering_ordinal: None,
            })
            .collect(),
    };
    MssqlIndexSnapshot {
        parent_kind: MssqlIndexParentKind::Table,
        parent_object: table,
        parent_schema: "dbo".into(),
        parent_name: "events".into(),
        index_id: 1,
        name: "cci_events".into(),
        parent_modified_without_offset: modified,
        type_code: 5,
        native_type: "CLUSTERED COLUMNSTORE".into(),
        parent_memory_optimized: Some(false),
        unique: false,
        primary_key: false,
        disabled: false,
        columns,
        configuration: None,
        columnstore: Some(Box::new(configuration)),
        filter: None,
        reserved_bytes: None,
        usage: MssqlIndexUsage::NotCollected,
    }
}

#[test]
fn configured_minutes_native_null_and_zero_ordinals_survive_exact_round_trip() {
    for minutes in [None, Some(0), Some(15)] {
        let mut index = native_index();
        index.columnstore.as_mut().unwrap().compression_delay_minutes = minutes;
        assert!(index.is_valid());
        let decoded: MssqlIndexSnapshot = serde_json::from_slice(&serde_json::to_vec(&index).unwrap()).unwrap();
        assert_eq!(decoded, index);
        let configuration = decoded.columnstore.unwrap();
        assert_eq!(configuration.compression_delay_minutes, minutes);
        assert_eq!(configuration.columns[1].column_store_order_ordinal, Some(0));
        assert_eq!(configuration.data_clustering_availability, MssqlCatalogAvailability::Unsupported);
        assert!(configuration.columns.iter().all(|column| column.data_clustering_ordinal.is_none()));
    }
}

#[test]
fn unsupported_denied_unknown_and_available_null_remain_distinct_without_borrowed_values() {
    for availability in [
        MssqlCatalogAvailability::Unsupported,
        MssqlCatalogAvailability::PermissionDenied,
        MssqlCatalogAvailability::Unknown,
    ] {
        let mut index = native_index();
        let configuration = index.columnstore.as_mut().unwrap();
        configuration.compression_delay_availability = availability;
        configuration.column_store_order_availability = availability;
        configuration.data_clustering_availability = availability;
        for column in &mut configuration.columns {
            column.column_store_order_ordinal = None;
        }
        assert!(index.is_valid());
        assert_eq!(serde_json::from_slice::<MssqlIndexSnapshot>(&serde_json::to_vec(&index).unwrap()).unwrap(), index);
        index.columnstore.as_mut().unwrap().compression_delay_minutes = Some(0);
        assert!(!index.is_valid());
    }
}

#[test]
fn native_owner_index_clock_and_column_mismatches_cannot_attach_configuration() {
    for change in [
        "database",
        "object",
        "created",
        "index",
        "modified",
        "column",
        "position",
        "name",
        "duplicate",
        "missing",
        "rowstore",
    ] {
        let mut index = native_index();
        let configuration = index.columnstore.as_mut().unwrap();
        match change {
            "database" => configuration.table.database_id += 1,
            "object" => configuration.table.object_id += 1,
            "created" => configuration.table.created_without_offset = "2026-11-11T07:00:00.123".into(),
            "index" => configuration.index_id += 1,
            "modified" => configuration.table_modified_without_offset = "2026-11-11T07:01:00.123".into(),
            "column" => configuration.columns[0].column_id = 99,
            "position" => configuration.columns[0].index_column_id = 99,
            "name" => configuration.columns[0].name = "foreign".into(),
            "duplicate" => configuration.columns[1] = configuration.columns[0].clone(),
            "missing" => {
                configuration.columns.pop();
            }
            "rowstore" => index.type_code = 2,
            _ => unreachable!(),
        }
        assert!(!index.is_valid(), "{change}");
    }
}

#[test]
fn positive_ordinals_are_unique_and_unavailable_ordinals_cannot_become_observed_zero() {
    let mut index = native_index();
    index.columnstore.as_mut().unwrap().columns[1].column_store_order_ordinal = Some(1);
    assert!(!index.is_valid());
    let mut index = native_index();
    index.columnstore.as_mut().unwrap().columns[0].data_clustering_ordinal = Some(0);
    assert!(!index.is_valid());
    let mut index = native_index();
    let configuration = index.columnstore.as_mut().unwrap();
    configuration.data_clustering_availability = MssqlCatalogAvailability::Available;
    configuration.columns[0].data_clustering_ordinal = Some(2);
    configuration.columns[1].data_clustering_ordinal = Some(1);
    assert!(index.is_valid());
}

#[test]
fn missing_nullable_fields_and_out_of_native_range_values_are_not_automatic_or_zero() {
    let configuration = native_index().columnstore.unwrap();
    let original = serde_json::to_value(configuration).unwrap();
    for change in [
        "missing-delay",
        "missing-order",
        "missing-clustering",
        "negative-delay",
        "wide-delay",
        "wide-order",
        "fractional-order",
    ] {
        let mut value = original.clone();
        match change {
            "missing-delay" => {
                value.as_object_mut().unwrap().remove("compression_delay_minutes");
            }
            "missing-order" => {
                value["columns"][0].as_object_mut().unwrap().remove("column_store_order_ordinal");
            }
            "missing-clustering" => {
                value["columns"][0].as_object_mut().unwrap().remove("data_clustering_ordinal");
            }
            "negative-delay" => value["compression_delay_minutes"] = serde_json::json!(-1),
            "wide-delay" => value["compression_delay_minutes"] = serde_json::json!(u64::MAX),
            "wide-order" => value["columns"][0]["column_store_order_ordinal"] = serde_json::json!(256),
            "fractional-order" => value["columns"][0]["column_store_order_ordinal"] = serde_json::json!(1.5),
            _ => unreachable!(),
        }
        assert!(serde_json::from_value::<MssqlColumnstoreConfiguration>(value).is_err(), "{change}");
    }
}

#[test]
fn a_configuration_is_used_only_for_the_index_it_names() {
    let configuration = native_index().columnstore.unwrap();
    assert!(configuration.is_for_index("dbo", "events", "cci_events"));
    assert!(!configuration.is_for_index("other", "events", "cci_events"));
    assert!(!configuration.is_for_index("dbo", "other", "cci_events"));
    assert!(!configuration.is_for_index("dbo", "events", "other"));
}

#[test]
fn columnstore_history_distinguishes_automatic_delay_from_lost_visibility() {
    let original = native_index();
    let mut next = original.clone();
    next.parent_modified_without_offset = "2026-11-12T12:00:00.000".into();
    next.columns.reverse();
    let config = next.columnstore.as_mut().unwrap();
    config.table_modified_without_offset.clone_from(&next.parent_modified_without_offset);
    config.columns.reverse();
    assert!(!original.definition_changed(&next));
    next.columnstore.as_mut().unwrap().compression_delay_minutes = Some(10);
    assert!(original.definition_changed(&next));
    let mut unknown = original.clone();
    unknown.columnstore.as_mut().unwrap().compression_delay_availability = MssqlCatalogAvailability::PermissionDenied;
    assert!(!unknown.definition_changed(&next));
    assert!(!next.definition_changed(&unknown));
}

#[test]
fn columnstore_history_notices_each_kind_of_order_only_if_it_was_measured() {
    let mut original = native_index();
    let options = original.columnstore.as_mut().unwrap();
    options.data_clustering_availability = MssqlCatalogAvailability::Available;
    options.columns[0].data_clustering_ordinal = Some(0);
    let mut next = original.clone();
    next.columnstore.as_mut().unwrap().columns[0].data_clustering_ordinal = Some(1);
    assert!(original.definition_changed(&next));
    let mut next = original.clone();
    next.columnstore.as_mut().unwrap().columns[0].column_store_order_ordinal = Some(0);
    assert!(original.definition_changed(&next));
    let mut next = original.clone();
    next.columns[0].name.push_str("_renamed");
    assert!(original.definition_changed(&next));
}

#[test]
fn the_catalog_bounds_columnstore_labels_and_uses_each_sources_own_visibility() {
    use crate::catalog::{presentation::NativeCatalog, projection::MssqlIndexPresentation};
    use culprit_model::{EngineId, SourceId, SourceOutcome, SourceState, coverage::sources};

    let mut index = native_index();
    let config = index.columnstore.as_mut().unwrap();
    for id in 3..=17 {
        let name = if id == 3 { "文".repeat(301) } else { format!("column_{id}") };
        index.columns.push(MssqlCatalogIndexColumn {
            index_column_id: id,
            column_id: id,
            name: name.clone(),
            ..index.columns[1].clone()
        });
        config.columns.push(MssqlColumnstoreColumn {
            index_column_id: id,
            column_id: id,
            name,
            ..config.columns[1].clone()
        });
    }
    assert!(index.is_valid());
    let index = index
        .into_index_stat(MssqlIndexPresentation {
            filter: None,
            filter_facts: None,
            last_read: None,
            counters_since: None,
            created_at_latest: None,
        })
        .unwrap();

    let engine = crate::test_support::engine();
    let source = |name, state| SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason: None };
    let mut coverage =
        [source(sources::TABLES, SourceState::Unavailable), source(sources::INDEXES, SourceState::Partial)];
    assert!(NativeCatalog::open(&EngineId::from_static("other"), &coverage, engine).is_none());
    let catalog = NativeCatalog::open(&crate::ID, &coverage, engine).unwrap();
    assert!(catalog.change_data_capture(None).is_none());
    let shown = catalog.columnstore_configuration(&index.row, index.native.as_ref()).unwrap();
    assert_eq!(shown["source_state"], serde_json::json!(SourceState::Partial));
    assert_eq!(shown["columns_total"], 17);
    assert_eq!(shown["columns_shown"], 16);
    assert_eq!(shown["columns"].as_array().unwrap().len(), 16);
    assert_eq!(shown["columns"][2]["name"], format!("{}…", "文".repeat(300)));

    coverage[0].state = SourceState::Collected;
    coverage[1].state = SourceState::Unavailable;
    let catalog = NativeCatalog::open(&crate::ID, &coverage, engine).unwrap();
    assert!(catalog.columnstore_configuration(&index.row, index.native.as_ref()).is_none());
    assert_eq!(catalog.change_data_capture(None).unwrap()["source_state"], serde_json::json!(SourceState::Collected));
}
