use super::fixture::{columns, row};
use super::*;
use crate::activity::reads::{census_scope::CensusScope, held::ActivityReader};
use crate::row::{NativeRow, Val, replace};
use culprit_model::Counter;
use culprit_protocol::SourceShutdown;

fn reader(
    major: i64,
    columns: Vec<NativeRow>,
    rows: Vec<NativeRow>,
) -> ActivityReader<crate::session::scripted::FakeRead> {
    let platform = replace(&crate::instance::fixture::metadata(), &[("major", Val::Text(major.to_string()))]);
    let context =
        replace(&crate::activity::reads::held::database_context::fixture::row(3), &[("major", Val::Int(major))]);
    let rows = rows.iter().map(|row| replace(row, &[("edition", Val::Int(3)), ("major", Val::Int(major))])).collect();
    crate::activity::reads::held::memory::fixture::reader(vec![
        Ok(vec![platform]),
        Ok(vec![crate::instance::fixture::epoch(100)]),
        Ok(vec![context]),
        Ok(columns),
        Ok(rows),
    ])
}

#[test]
fn the_inventory_knows_its_own_columns_and_which_of_them_are_limits() {
    let (counters, limits): (Vec<_>, Vec<_>) =
        (names().map(inventory_name).collect(), limit_names().map(limit_inventory_name).collect());
    assert!(counters.iter().all(|name| is_inventory_name(name) && !is_limit(name)));
    assert!(limits.iter().all(|name| is_inventory_name(name) && is_limit(name)));
    assert!(!is_inventory_name("workload_group.name") && !is_limit("workload_group_limits.name"));
}

#[tokio::test]
async fn selected_original_group_keeps_exact_current_peak_rejections_and_stored_fractional_limits_in_one_read() {
    let mut reader = reader(17, columns(true), vec![row()]);
    let result = reader.observe_memory(CensusScope::Database).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let rows = result.unwrap().into_observations().unwrap();
    let group = rows[0].workload_group_tempdb.as_ref().unwrap();
    assert_eq!((&group.group_id, &group.pool_id), (&"7".to_owned(), &"2".to_owned()));
    assert_eq!(group.current_kibibytes, Some(Counter::new(0)));
    assert_eq!(group.peak_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(group.limit_violations, Some(Counter::new(3)));
    assert_eq!(group.statistics_started_without_offset.as_deref(), Some("2020-01-01T05:59:00.003"));
    assert_eq!(group.stored_limits.as_ref().unwrap().fixed_mebibytes.as_deref(), Some("0.5"));
    assert_eq!(group.stored_limits.as_ref().unwrap().percent.as_deref(), Some("10.25"));
    assert_eq!(reader.query_count(), 5);
    let sql = &reader.session().calls[4].sql;
    assert!(sql.contains("wg.group_id=mg.group_id AND wg.pool_id=mg.pool_id"));
    assert!(sql.contains("wc.group_id=wg.group_id AND wc.pool_id=wg.pool_id"));
    assert!(sql.contains("OPTION(MAXDOP 1, LOOP JOIN)"));
    assert!(!sql.contains("GROUP BY") && !sql.contains("ORDER BY"));
    assert!(reader.session().calls[3].sql.contains("VIEW ANY DEFINITION"));
    assert!(reader.session().calls[3].sql.contains("ProductMajorVersion'))>=17"));
    assert_eq!(reader.session().closed, 1);
}

#[tokio::test]
async fn sql_server_2022_and_unavailable_optional_group_layout_preserve_existing_memory_observations() {
    for (major, columns) in [
        (16, columns(true)),
        (17, crate::activity::reads::held::memory::fixture::columns()),
        (
            17,
            columns(true)
                .into_iter()
                .filter(|row| row.str("name").as_deref() != Some("workload_group.tempdb_data_space_kb"))
                .collect(),
        ),
    ] {
        let mut reader = reader(major, columns, vec![row()]);
        let result = reader.observe_memory(CensusScope::Database).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let rows = result.unwrap().into_observations().unwrap();
        assert!(rows[0].workload_group_tempdb.is_none());
        assert_eq!(rows[0].requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(reader.query_count(), 5);
        assert!(!reader.session().calls[4].sql.contains("JOIN sys.dm_resource_governor_workload_groups"));
    }
}

#[tokio::test]
async fn denied_stored_catalog_preserves_counters_and_native_null_limits_remain_distinct_from_unavailable() {
    for stored in [false, true] {
        let native = replace(
            &row(),
            &[(limit_alias(LIMITS[0]).as_str(), Val::Null), (limit_alias(LIMITS[1]).as_str(), Val::Null)],
        );
        let mut reader = reader(17, columns(stored), vec![native]);
        let result = reader.observe_memory(CensusScope::Database).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let rows = result.unwrap().into_observations().unwrap();
        let group = rows[0].workload_group_tempdb.as_ref().unwrap();
        assert_eq!(group.limit_violations, Some(Counter::new(3)));
        assert_eq!(group.stored_limits.is_some(), stored);
        assert_eq!(group.limits_need.as_deref(), (!stored).then_some("VIEW ANY DEFINITION"));
        if let Some(limits) = &group.stored_limits {
            assert_eq!(limits.fixed_mebibytes, None);
            assert_eq!(limits.percent, None);
        }
    }
}

#[tokio::test]
async fn native_null_current_lifetime_peak_and_rejections_never_become_a_healthy_zero() {
    let changes = FIELDS.iter().map(|field| (alias(field.name), Val::Null)).collect::<Vec<_>>();
    let native =
        replace(&row(), &changes.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>());
    let mut reader = reader(17, columns(false), vec![native]);
    let result = reader.observe_memory(CensusScope::Database).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let rows = result.unwrap().into_observations().unwrap();
    let group = rows[0].workload_group_tempdb.as_ref().unwrap();
    assert_eq!(group.current_kibibytes, None);
    assert_eq!(group.peak_kibibytes, None);
    assert_eq!(group.limit_violations, None);
    assert_eq!(group.statistics_started_without_offset, None);
    for field in FIELDS {
        assert!(rows[0].native_null_columns.contains(&inventory_name(field.name)));
    }
}

#[tokio::test]
async fn wrong_group_pool_partial_keys_and_malformed_values_fail_without_fallback_or_borrowing_another_group() {
    for (name, value) in [
        (alias("group_id"), Val::Int(8)),
        (alias("pool_id"), Val::Int(3)),
        (alias("group_id"), Val::Null),
        (alias("peak_tempdb_data_space_kb"), Val::Float(1.5)),
        (alias("statistics_start_time"), Val::Text("2020-01-01T05:59:00Z".into())),
        (limit_alias("pool_id"), Val::Int(3)),
        (limit_alias(LIMITS[1]), Val::Float(101.0)),
    ] {
        let mut reader = reader(17, columns(true), vec![replace(&row(), &[(name.as_str(), value)])]);
        let result = reader.observe_memory(CensusScope::Database).await;
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        assert!(result.is_err(), "{name}");
        assert_eq!(reader.query_count(), 5);
    }
}

#[tokio::test]
async fn masked_group_ids_do_not_attach_shared_tempdb_context_or_drop_native_memory_evidence() {
    let native = replace(&row(), &[("grant_group_id", Val::Int(0)), (alias("group_id").as_str(), Val::Int(0))]);
    let mut reader = reader(17, columns(true), vec![native]);
    let result = reader.observe_memory(CensusScope::Database).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let rows = result.unwrap().into_observations().unwrap();
    assert!(rows[0].workload_group_tempdb.is_none());
    assert_eq!(rows[0].granted_kibibytes, Some(Counter::new(65_536)));
}

#[tokio::test]
async fn an_impossible_amount_of_a_group_costs_only_itself() {
    let column = alias("tempdb_data_space_kb");
    let mut reader = reader(17, columns(true), vec![replace(&row(), &[(column.as_str(), Val::Int(-1))])]);
    let read = reader.observe_memory(CensusScope::Database).await.unwrap().finish().unwrap();
    let group = read.observations[0].workload_group_tempdb.as_ref().unwrap();
    assert_eq!(group.current_kibibytes, None);
    assert!(group.peak_kibibytes.is_some());
    assert_eq!(read.unread_counts, [crate::row::lacks(&column, 1)]);
}
