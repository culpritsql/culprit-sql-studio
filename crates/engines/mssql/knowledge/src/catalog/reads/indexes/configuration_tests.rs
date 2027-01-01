use crate::catalog::indexes::{MAX_MSSQL_CONFIGURATION_PARTITIONS, MssqlIndexUsage};
use crate::catalog::reads::indexes::IndexState;
use crate::catalog::reads::indexes::fixture::columns;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::Result;
use serde_json::json;

fn partitions(index: u32, count: usize) -> String {
    let rows=(1..=count).map(|number| json!({
        "object_id":100,"index_id":index,"partition_id":(9_007_199_254_740_993_u64+number as u64).to_string(),
        "partition_number":number,"hobt_id":(9_007_199_254_741_993_u64+number as u64).to_string(),
        "data_compression":if number==1{0}else{2},"data_compression_description":if number==1{"NONE"}else{"PAGE"},
        "xml_compression":false,"xml_compression_description":"OFF"
    })).collect::<Vec<_>>();
    serde_json::to_string(&rows).unwrap()
}
fn row() -> NativeRow {
    replace(
        &crate::catalog::reads::indexes::fixture::row(),
        &[("configuration_partitions", Val::Text(partitions(2, 2)))],
    )
}
fn decoded(row: &NativeRow) -> Result<crate::catalog::reads::indexes::NativeIndex> {
    crate::catalog::reads::indexes::fixture::decode(
        row,
        &crate::catalog::reads::indexes::fixture::layout(IndexState::Use),
    )
}
#[tokio::test]
async fn one_existing_index_query_retains_native_options_and_each_exact_partition() {
    let original = decoded(&row()).unwrap().snapshot;
    let configuration = original.configuration.as_ref().unwrap();
    assert_eq!(configuration.options.as_ref().unwrap().fill_factor, Some(0));
    assert_eq!(configuration.partitions.len(), 2);
    assert!(configuration.partitions_complete);
    assert_eq!(configuration.partitions[0].data_compression, Some(0));
    assert_eq!(configuration.partitions[1].data_compression, Some(2));
    assert_eq!(configuration.partitions[0].partition_id, "9007199254740994");
    let mut reader = FakeRead::new(vec![Ok(columns()), Ok(vec![row()])]);
    let indexes =
        crate::catalog::reads::indexes::application(&mut reader, IndexState::Use).await.unwrap().table_indexes;
    assert_eq!(reader.calls.len(), 2);
    assert_eq!(indexes[0].native.as_ref().and_then(|m| m.configuration.as_ref()), Some(configuration));
    let query = &reader.calls[1].sql;
    assert!(query.contains(" TOP (@P1) DB_ID() AS database_id"));
    assert_eq!(query.matches("FROM sys.partitions cp").count(), 1, "once for all indexes of a part");
    assert!(query.contains(&format!("SELECT TOP({}) cp.object_id", MAX_MSSQL_CONFIGURATION_PARTITIONS + 1)));
    assert!(query.contains("cp.object_id=o.object_id AND cp.index_id=i.index_id"));
    for forbidden in
        ["DBCC", "sp_spaceused", "dm_db_index_physical_stats", "UPDATE STATISTICS", "ALTER INDEX", "SELECT *"]
    {
        assert!(!query.contains(forbidden));
    }
}
#[test]
fn nullable_optional_column_refusals_preserve_independent_native_fields_and_old_index_usage() {
    for status in [1, 2, 3] {
        let changed = replace(
            &row(),
            &[("configuration_fill_factor_availability", Val::Int(status)), ("configuration_fill_factor", Val::Null)],
        );
        let result = decoded(&changed).unwrap().snapshot;
        let options = result.configuration.unwrap().options.clone().unwrap();
        assert!(options.fill_factor.is_none());
        assert_eq!(options.allow_row_locks, Some(true));
        assert!(matches!(result.usage, MssqlIndexUsage::Observed(_)));
    }
    let native_null = decoded(&replace(&row(), &[("configuration_fill_factor", Val::Null)])).unwrap().snapshot;
    assert_eq!(native_null.configuration.unwrap().options.unwrap().fill_factor, None);
    let invalid = replace(&row(), &[("configuration_fill_factor_availability", Val::Int(2))]);
    assert!(decoded(&invalid).is_err());
}
#[test]
fn a_partition_prefix_keeps_its_limit_and_checks_the_unretained_lookahead_owner() {
    let count = MAX_MSSQL_CONFIGURATION_PARTITIONS + 1;
    let bounded = replace(&row(), &[("configuration_partitions", Val::Text(partitions(2, count)))]);
    let observed = decoded(&bounded).unwrap().snapshot.configuration.unwrap();
    assert_eq!(observed.partitions.len(), MAX_MSSQL_CONFIGURATION_PARTITIONS);
    assert!(!observed.partitions_complete);
    let mut raw: serde_json::Value = serde_json::from_str(&partitions(2, count)).unwrap();
    raw[count - 1]["index_id"] = json!(3);
    assert!(decoded(&replace(&row(), &[("configuration_partitions", Val::Text(raw.to_string()))])).is_err());
    assert!(decoded(&replace(&row(), &[("configuration_partitions", Val::Text(partitions(2, count + 1)))])).is_err());
}
#[test]
fn malformed_missing_or_wrong_owner_rows_never_become_a_default_or_an_index_wide_state() {
    for field in
        ["configuration_fill_factor", "configuration_partitions", "configuration_data_compression_availability"]
    {
        let mut missing = row();
        missing.retain_columns(|column| column != field);
        assert!(decoded(&missing).is_err(), "{field}");
    }
    for cause in ["object", "index", "duplicate", "zero", "description", "xml", "native-boolean"] {
        let mut raw: serde_json::Value = serde_json::from_str(&partitions(2, 2)).unwrap();
        match cause {
            "object" => raw[1]["object_id"] = json!(101),
            "index" => raw[1]["index_id"] = json!(0),
            "duplicate" => raw[1]["partition_id"] = raw[0]["partition_id"].clone(),
            "zero" => raw[0]["partition_id"] = json!("0"),
            "description" => raw[0]["data_compression_description"] = json!("PAGE"),
            "xml" => raw[0]["xml_compression_description"] = json!("ON"),
            _ => raw[0]["xml_compression"] = json!(2),
        }
        assert!(
            decoded(&replace(&row(), &[("configuration_partitions", Val::Text(raw.to_string()))])).is_err(),
            "{cause}"
        );
    }
}
#[test]
fn heap_partition_configuration_stays_on_the_existing_table_projection_without_index_population_expansion() {
    let heap = replace(
        &crate::catalog::reads::tables::fixture::row(),
        &[("is_heap", Val::Int(1)), ("configuration_partitions", Val::Text(partitions(0, 2)))],
    );
    let decoded =
        crate::catalog::reads::tables::decode(&heap, &crate::catalog::reads::tables::fixture::layout(true)).unwrap();
    let configuration = decoded.heap_configuration.unwrap();
    assert_eq!(configuration.index_id, 0);
    assert!(configuration.name.is_none() && configuration.options.is_none());
    assert_eq!(configuration.partitions.len(), 2);
    let query = crate::catalog::reads::tables::select_sql(&crate::catalog::reads::tables::fixture::layout(true));
    assert_eq!(query.matches("FROM sys.partitions cp WHERE cp.index_id=0").count(), 1, "the heaps, all at once");
    assert!(
        crate::catalog::reads::tables::decode(
            &replace(&heap, &[("is_heap", Val::Int(0))]),
            &crate::catalog::reads::tables::fixture::layout(true)
        )
        .is_err()
    );
}

#[test]
fn missing_partition_layout_withholds_only_its_companion_not_the_original_index_or_usage() {
    for status in [1, 2, 3] {
        let changed = replace(
            &row(),
            &[
                ("configuration_partition_identity_availability", Val::Int(status)),
                ("configuration_partitions", Val::Null),
            ],
        );
        let native = decoded(&changed).unwrap().snapshot;
        assert!(matches!(native.usage, MssqlIndexUsage::Observed(_)));
        assert_eq!(native.name, "ix_child");
        let configuration = native.configuration.unwrap();
        assert!(configuration.partitions.is_empty() && !configuration.partitions_complete);
        assert_eq!(configuration.options.as_ref().unwrap().allow_row_locks, Some(true));
    }
}

#[test]
fn an_available_empty_companion_keeps_a_non_heap_table_without_accepting_missing_partition_data() {
    let native = crate::catalog::reads::tables::fixture::row();
    let layout = crate::catalog::reads::tables::fixture::layout(true);
    let table = crate::catalog::reads::tables::decode(&native, &layout).unwrap();
    assert_eq!(table.is_heap, Some(false));
    assert!(table.heap_configuration.is_none());
    let missing = replace(&native, &[("configuration_partitions", Val::Null)]);
    assert!(crate::catalog::reads::tables::decode(&missing, &layout).is_err());
    let malformed = replace(&native, &[("configuration_partitions", Val::Text("not JSON".into()))]);
    assert!(crate::catalog::reads::tables::decode(&malformed, &layout).is_err());
}

/// A server refuses the whole statement for one column that it lacks, or that the login may not read.
#[test]
fn a_release_without_a_column_and_a_login_without_its_right_keep_the_rest() {
    use crate::catalog::MssqlCatalogAvailability::{PermissionDenied, Unsupported};
    use crate::catalog::reads::indexes::configuration::{columns, partitions, projection};
    use crate::catalog::reads::optional_columns::{OptionalColumns, fixture::rows};
    use crate::catalog::{sql::CatalogWindow, visibility::code};

    let named: Vec<_> = columns(true).collect();
    let of_2019 = OptionalColumns::of_release(15, named.iter().copied());
    let fields = projection(true, "o", &of_2019);
    assert!(partitions(true, CatalogWindow::All, &of_2019).contains("CAST(NULL AS bit)"), "it came with 2022");
    assert!(!partitions(true, CatalogWindow::All, &of_2019).contains("cp.xml_compression"));
    assert!(fields.contains(&format!("{} AS configuration_xml_compression_availability", code(Unsupported))));
    assert!(fields.contains("i.fill_factor AS configuration_fill_factor,0 AS configuration_fill_factor_availability"));
    // Without what tells one partition from another, the read doesn't ask for them.
    let mut answer = rows(&named, 17, 3);
    for row in &mut answer {
        if crate::row::text(row, "view_name").unwrap() == "sys.partitions" {
            *row = replace(row, &[("may_read_view", Val::Int(0)), ("may_read_column", Val::Int(0))]);
        }
    }
    let denied = OptionalColumns::decode(&answer).unwrap();
    assert!(partitions(true, CatalogWindow::All, &denied).is_empty());
    let fields = projection(true, "o", &denied);
    assert!(!fields.contains("@partition") && fields.contains("i.is_padded AS configuration_is_padded"), "{fields}");
    let availability = format!("{} AS configuration_partition_identity_availability", code(PermissionDenied));
    assert!(fields.contains(&availability));
}
