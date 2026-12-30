use super::*;

pub(super) fn configured_identity() -> Rec {
    let original = identity();
    let mut fields = original.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("configured_log_database_id", Val::Int(7)),
        ("configured_log_group_id", Val::Int(12)),
        ("configured_log_workload_group", Val::Int(9_007_199_254_740_993)),
        ("configured_log_resource_pool", Val::Int(0)),
        ("configured_log_instance", Val::Null),
        ("configured_log_observed_at", Val::Text("2020-01-01T06:01:59Z".into())),
    ]);
    Rec::of(&fields)
}

#[tokio::test]
async fn governance_configuration_is_a_separate_point_in_the_existing_identity_query_and_close_owner() {
    let mut source = source_initial(true, false, configured_identity(), identity());
    let frame = source.observe().await.unwrap();
    let coverage = frame.sources.iter().find(|source| source.source == CONFIGURED_LOG_RATES_SOURCE).unwrap();
    assert_eq!(coverage.records, 1);
    assert!(!coverage.complete_scope);
    assert_eq!(frame.context.observed_from, canonical_time("2020-01-01T06:01:59Z").unwrap());
    let before_finish = source.query_count();
    assert_eq!(record_count(&frame), 12);
    let point = frame
        .batches
        .iter()
        .find_map(|batch| match &batch.population {
            OperationalPopulation::ConfiguredLogRates(point) => Some(point),
            _ => None,
        })
        .unwrap();
    assert_eq!(point.workload_group_bytes_per_second, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.resource_pool_bytes_per_second, Some(Counter::new(0)));
    assert!(point.instance_bytes_per_second.is_none());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), before_finish + 1);
    assert_eq!(
        source
            .trace
            .calls()
            .iter()
            .filter(|call| call.sql.contains("primary_max_log_rate AS configured_log_workload_group"))
            .count(),
        1
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn malformed_optional_configuration_does_not_erase_other_operational_facts_or_retry_native_metadata() {
    let initial = replace(&configured_identity(), &[("configured_log_instance", Val::Int(-1))]);
    let mut source = source_initial(true, false, initial, identity());
    let frame = source.observe().await.unwrap();
    assert_eq!(record_count(&frame), 11);
    let coverage = frame.sources.iter().find(|source| source.source == CONFIGURED_LOG_RATES_SOURCE).unwrap();
    assert_eq!(coverage.state, SourceState::Unavailable);
    assert_eq!(coverage.records, 0);
    assert!(
        !frame.batches.iter().any(|batch| matches!(batch.population, OperationalPopulation::ConfiguredLogRates(_)))
    );
    assert_eq!(
        source
            .trace
            .calls()
            .iter()
            .filter(|call| call.sql.contains("primary_max_log_rate AS configured_log_workload_group"))
            .count(),
        1
    );
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_copy_shows_the_limits_of_its_log_although_they_come_before_it_says_which_one_it_is() {
    let read_only = [("updateability", Val::Text("READ_ONLY".into()))];
    let before = [("configured_log_observed_at", Val::Text("2020-01-01T05:59:59Z".into()))];
    let first = replace(&replace(&configured_identity(), &read_only), &before);
    let last = replace(&identity(), &read_only);
    let mut replies = replies_with_properties(true, false, first, last, property_clock(true, "2020-01-01T06:02:00Z"));
    replies.insert(2, Ok(vec![copy_named(Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()))]));
    let mut source = operational(FakeRead::new(replies), &CollectionSubject::Database, &budget()).unwrap();
    let frame = source.observe().await.unwrap();
    let limits = frame.sources.iter().find(|source| source.source == CONFIGURED_LOG_RATES_SOURCE).unwrap();
    assert_eq!(limits.records, 1);
    assert_eq!(frame.context.observed_from, canonical_time("2020-01-01T05:59:59Z").unwrap());
    assert_eq!(frame.context.database_writable, Some(false));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
