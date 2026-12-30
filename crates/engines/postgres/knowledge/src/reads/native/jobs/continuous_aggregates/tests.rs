use super::*;
use crate::reads::{
    native::jobs::test_support::*,
    progress::test_support::{Reader, row},
};
use crate::timescale::jobs::evidence::TimescaleMaterialization;

fn catalog_with_aggregates(granular: bool) -> Vec<Row> {
    let mut result = catalog();
    let mut fields = vec![
        ("hypertable_schema", 19),
        ("hypertable_name", 19),
        ("view_schema", 19),
        ("view_name", 19),
        ("view_owner", 19),
        ("materialized_only", 16),
        ("compression_enabled", 16),
        ("materialization_hypertable_schema", 19),
        ("materialization_hypertable_name", 19),
    ];
    if granular {
        fields.push(("granular_refresh_enabled", 16));
    }
    let fields =
        fields.into_iter().map(|(name, oid)| serde_json::json!({"name": name, "oid": oid})).collect::<Vec<_>>();
    let current = replace(&result[4], "columns", Some(&serde_json::to_string(&fields).unwrap()));
    let current = replace(&current, "view_oid", Some("18004"));
    result[4] = replace(&current, "can_select", Some("t"));
    result
}
pub(in crate::reads::native::jobs) fn aggregate(granular: Option<&str>) -> Row {
    aggregate_with_frontier(granular, None)
}

fn aggregate_with_frontier(granular: Option<&str>, frontier: Option<[&str; 3]>) -> Row {
    let mut fields = vec![
        ("observed_at", Some(AT)),
        ("hypertable_schema", Some("public")),
        ("hypertable_name", Some("raw readings")),
        ("view_schema", Some("public")),
        ("view_name", Some("hourly readings")),
        ("view_owner", Some("aggregate_owner")),
        ("materialized_only", Some("f")),
        ("compression_enabled", Some("t")),
        ("materialization_hypertable_schema", Some("_timescaledb_internal")),
        ("materialization_hypertable_name", Some("_materialized_hypertable_2")),
        ("granular_refresh_enabled", granular),
    ];
    if let Some([watermark, lowest, greatest]) = frontier {
        fields.extend([
            ("mat_hypertable_id", Some("2")),
            ("watermark", Some(watermark)),
            ("lowest_modified_value", Some(lowest)),
            ("greatest_modified_value", Some(greatest)),
        ]);
    }
    row(&fields)
}
pub(in crate::reads::native::jobs) fn reader_with_aggregates(rows: Vec<Row>, granular: bool) -> Reader {
    let mut io = reader();
    let catalog = catalog_with_aggregates(granular);
    io.replies[2] = Ok(catalog.clone());
    io.replies[7] = Ok(catalog);
    io.replies.insert(5, Ok(rows));
    io
}
async fn captured(io: &mut Reader) -> Result<JobRead> {
    capture(io, "fixture.invalid", 9, &LIMIT).await
}

#[tokio::test]
async fn original_public_configuration_uses_one_paid_select_and_preserves_unknown_optional_columns() {
    for granular in [true, false] {
        let mut io = reader_with_aggregates(vec![aggregate(granular.then_some("f"))], granular);
        let read = captured(&mut io).await.unwrap();
        assert_eq!(io.calls.len(), 9);
        assert_eq!(read.sources[2].records, 1);
        assert!(read.sources[2].complete_scope);
        let TimescaleJobPoint::Aggregate(point) = read.observations[2].scheduler_point().unwrap().2 else { panic!() };
        assert_eq!(point.view.name, "hourly readings");
        assert_eq!(point.source_hypertable.name, "raw readings");
        assert_eq!(point.materialization_hypertable.name, "_materialized_hypertable_2");
        assert!(!point.materialized_only);
        assert!(point.compression_enabled);
        assert_eq!(point.granular_refresh_enabled, granular.then_some(false));
        let sql = &io.calls[5];
        assert!(sql.ends_with(
            "ORDER BY pg_catalog.jsonb_build_array(c.view_schema,c.view_name)=ANY($1::text[]::jsonb[]) DESC,c.view_schema,c.view_name LIMIT 65"
        ));
        assert_eq!(sql.contains("c.granular_refresh_enabled::text"), granular);
        for forbidden in [
            "view_definition",
            "j.config",
            "cagg_watermark",
            "refresh_continuous_aggregate",
            "hypertable_detailed_size",
            "pg_relation_size",
            "aggregate_owner",
            "raw readings",
        ] {
            assert!(!sql.contains(forbidden), "{forbidden}");
        }
    }
}

/// The read takes one row more than it shows, and leaves out the last one. In another order, that is a view with an objective.
#[test]
fn both_statements_give_the_views_in_the_order_in_which_the_server_chose_them() {
    for granular in [true, false] {
        let order = |sql: String| sql.rsplit_once(" ORDER BY ").unwrap().1.to_owned();
        let chosen = order(jobs::continuous_aggregate_sql(granular, 65));
        let given = order(jobs::continuous_aggregate_materialization_sql(granular, 65));
        assert_eq!(chosen.replace("c.", "cfg."), given + " LIMIT 65");
    }
}

#[tokio::test]
async fn denied_and_wrong_catalog_types_do_not_erase_job_history_or_start_an_aggregate_query() {
    for denied in [true, false] {
        let mut io = reader();
        let mut catalog = catalog_with_aggregates(true);
        catalog[4] = if denied {
            replace(&catalog[4], "can_select", Some("f"))
        } else {
            let mut fields: Vec<serde_json::Value> =
                serde_json::from_str(&catalog[4].text("columns").unwrap()).unwrap();
            fields.iter_mut().find(|field| field["name"] == "materialized_only").unwrap()["oid"] =
                serde_json::json!(25);
            replace(&catalog[4], "columns", Some(&serde_json::to_string(&fields).unwrap()))
        };
        io.replies[2] = Ok(catalog.clone());
        io.replies[7] = Ok(catalog);
        let read = captured(&mut io).await.unwrap();
        assert_eq!(io.calls.len(), 8);
        assert_eq!(read.observations.len(), 2);
        assert_eq!(
            read.sources[2].error_code,
            Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
        );
        assert!(io.calls.iter().all(|sql| !sql.contains("FROM timescaledb_information.continuous_aggregates")));
    }
}

#[tokio::test]
async fn aggregate_limit_and_shared_caller_limit_are_explicit_without_an_extra_page_or_budget() {
    let mut io = reader_with_aggregates(vec![aggregate(None); 65], false);
    let read = captured(&mut io).await.unwrap();
    assert_eq!(read.sources[2].records, 64);
    assert!(!read.sources[2].complete_scope);
    assert_eq!(read.sources[2].stopped, Some(CollectionStop::RowLimit));
    assert_eq!(io.calls.len(), 9);
    let mut io = reader_with_aggregates(vec![aggregate(None)], false);
    // Two places are too few to share, so they go to the jobs.
    io.replies.drain(4..6);
    let budget = CollectionBudget { max_snapshot_rows: 2, ..CollectionBudget::default().intersection(&LIMIT) };
    let read = capture(&mut io, "fixture.invalid", 9, &budget).await.unwrap();
    assert_eq!(read.sources[2].state, culprit_model::SourceState::Unavailable);
    assert_eq!(read.sources[2].stopped, Some(CollectionStop::RowLimit));
    assert_eq!(read.observations.len(), 1);
    assert_eq!(io.calls.len(), 7);
}

#[tokio::test]
async fn a_settled_denial_keeps_other_sources_but_cancellation_stops_before_final_verification() {
    let mut io = reader_with_aggregates(vec![], false);
    io.replies[5] = Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "owned denied-view control"));
    let read = captured(&mut io).await.unwrap();
    assert_eq!(read.observations.len(), 2);
    assert_eq!(read.sources[2].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(io.calls.len(), 9);
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::CancellationUnconfirmed,
    ] {
        let mut io = reader_with_aggregates(vec![], false);
        io.replies[5] = Err(stop.error());
        let error = captured(&mut io).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(io.calls.len(), 6);
    }
}

#[tokio::test]
async fn extension_or_view_replacement_discards_provisional_configuration_and_zero_is_not_freshness() {
    let mut io = reader_with_aggregates(vec![], false);
    let read = captured(&mut io).await.unwrap();
    assert_eq!(read.sources[2].state, culprit_model::SourceState::Empty);
    assert_eq!(read.sources[2].records, 0);
    assert_eq!(read.observations.len(), 2);
    let mut io = reader_with_aggregates(vec![aggregate(None)], false);
    let mut changed = catalog_with_aggregates(false);
    changed[4] = replace(&changed[4], "view_oid", Some("28004"));
    io.replies[8] = Ok(changed);
    assert_eq!(CollectionStop::from_error(&captured(&mut io).await.unwrap_err()), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn a_qualified_materialization_read_preserves_the_finite_pending_range_but_drops_a_changed_catalog() {
    let data = aggregate_with_frontier(None, Some(["1762000000000000", "1761900000000000", "1761903599999999"]));
    for stable in [true, false] {
        let mut io = reader_with_aggregates(vec![data.clone()], false);
        for index in [2, 8] {
            let cat = io.replies[index].as_mut().unwrap();
            cat[4] = replace(&cat[4], "materialization_catalog", (stable || index == 2).then_some("18001.1"));
        }
        let snapshot = captured(&mut io).await.unwrap();
        let TimescaleJobPoint::Aggregate(point) = snapshot.observations[2].scheduler_point().unwrap().2 else {
            panic!()
        };
        assert_eq!(io.calls.len(), 9);
        assert!(io.calls[5].contains("ORDER BY i.lowest_modified_value LIMIT 1"));
        assert_eq!(point.materialization.is_some(), stable);
        if stable {
            let state = point.materialization.as_ref().unwrap();
            let pending = state.pending.as_ref().unwrap();
            assert!(pending.from < pending.through && pending.through < state.boundary);
        }
    }
}

#[test]
fn an_open_invalidation_or_missing_watermark_does_not_claim_a_changed_historical_bucket() {
    let aggregate = aggregate(None);
    let open = aggregate_with_frontier(None, Some(["1762000000000000", "1761900000000000", "9223372036854775807"]));
    let open = jobs::ContinuousAggregateRow::decode(|name| open.value(name)).unwrap();
    let state = open.materialization.unwrap();
    let projected = TimescaleMaterialization::from_native_micros(state.watermark, state.modified_range).unwrap();
    assert!(projected.pending.is_none());
    assert!(jobs::ContinuousAggregateRow::decode(|name| aggregate.value(name)).unwrap().materialization.is_none());
}

#[tokio::test]
async fn losing_optional_catalog_access_retries_only_the_public_configuration() {
    let mut io = reader_with_aggregates(vec![aggregate(None)], false);
    let catalog = io.replies[2].as_mut().unwrap();
    catalog[4] = replace(&catalog[4], "materialization_catalog", Some("18001.1"));
    io.replies.insert(5, Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "catalog permission changed")));
    let snapshot = captured(&mut io).await.unwrap();
    assert!(io.calls[5].contains("continuous_aggs_watermark"));
    assert!(!io.calls[6].contains("continuous_aggs_watermark"));
    assert_eq!(io.calls.len(), 10);
    let TimescaleJobPoint::Aggregate(aggregate) = snapshot.observations[2].scheduler_point().unwrap().2 else {
        panic!()
    };
    assert_eq!(aggregate.view.name, "hourly readings");
    assert!(aggregate.materialization.is_none());
}
