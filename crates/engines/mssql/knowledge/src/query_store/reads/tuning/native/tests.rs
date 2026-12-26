use super::fixture::{forced_row, layout, layout_row, option_row, partial_layout, recommendation_row};
use super::*;
use crate::row::{Val, replace};
use crate::session::scripted::{FakeRead, refusal};
use crate::workload_advice::QueryStoreScope;
use culprit_model::Counter;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn bigint_failures_keep_precision_and_null_or_malformed_values_never_become_zero() {
    let mut reader = FakeRead::new(vec![Ok(vec![forced_row()])]);
    let facts = read_kind(&mut reader, Kind::ForcedPlans, &layout(), 3).await.unwrap().unwrap().rows;
    let TuningRow::ForcedPlan(value) = &facts[0] else { panic!("forced plan") };
    assert_eq!(value.failures, Counter::new(9_007_199_254_740_993));
    assert_eq!(value.reset, culprit_model::ResetMarker::Unknown);
    let missing = replace(&forced_row(), &[("force_failure_count", Val::Null)]);
    assert!(read_kind(&mut FakeRead::new(vec![Ok(vec![missing])]), Kind::ForcedPlans, &layout(), 3).await.is_err());
    let negative = replace(&forced_row(), &[("plan_id", Val::Int(8)), ("force_failure_count", Val::Int(-1))]);
    let mut reader = FakeRead::new(vec![Ok(vec![negative, forced_row()])]);
    let read = read_kind(&mut reader, Kind::ForcedPlans, &layout(), 3).await.unwrap().unwrap();
    assert_eq!(read.rows.len(), 1);
    let [gap] = read.unread_counts.as_slice() else { panic!("{:?}", read.unread_counts) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("force_failure_count", 1, true));
    let unreadable = replace(&recommendation_row(), &[("query_id", Val::Text("-1".into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![unreadable])]);
    assert!(read_kind(&mut reader, Kind::Recommendations, &layout(), 3).await.is_err(), "an ID isn't a count");
}
#[tokio::test]
async fn recommendation_time_cpu_and_aborted_counts_drive_the_same_app_projection_without_losing_native_evidence() {
    let mut reader = FakeRead::new(vec![Ok(vec![recommendation_row()])]);
    let facts = read_kind(&mut reader, Kind::Recommendations, &layout(), 3).await.unwrap().unwrap().rows;
    let TuningRow::Recommendation(value) = &facts[0] else { panic!("recommendation") };
    assert_eq!(value.regressed.executions, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(value.regressed.stdev_cpu_us, None);
    assert_eq!(value.valid_since_without_offset.as_deref(), Some("2020-01-01T00:00:00.1533333"));
    assert_eq!(value.valid_since_utc_estimate.as_deref(), Some("2019-12-31T22:00:00.000000000Z"));
    let mut advice = crate::workload_advice::TuningAdvice::default();
    facts.into_iter().next().unwrap().append_to(&mut advice);
    assert!(advice.recommendations[0].error_prone, "integer comparison must happen before display rounding");
    assert!((advice.recommendations[0].estimated_gain.unwrap() - 8.0 / 10.5).abs() < 1e-12);
    let sql = recommendations_sql();
    assert!(sql.contains("$.planForceDetails.regressedPlanAbortedCount"));
    assert!(!sql.contains("PlanErrorCount"));
    for invalid in [
        replace(&recommendation_row(), &[("regressed_cpu", Val::Text("NaN".into()))]),
        replace(&recommendation_row(), &[("regressed_aborted", Val::Text("1.5".into()))]),
        replace(&recommendation_row(), &[("score", Val::Int(101))]),
    ] {
        assert!(
            read_kind(&mut FakeRead::new(vec![Ok(vec![invalid])]), Kind::Recommendations, &layout(), 3).await.is_err()
        );
    }
}
#[tokio::test]
async fn recommendations_are_ordered_here_and_not_on_a_server_that_lacks_memory() {
    let named = |name: &str| replace(&recommendation_row(), &[("name", Val::Text(name.into()))]);
    let mut reader = FakeRead::new(vec![Ok(vec![named("PR_3"), named("PR_1"), named("PR_2")])]);
    let facts = read_kind(&mut reader, Kind::Recommendations, &layout(), 3).await.unwrap().unwrap().rows;
    let names: Vec<_> = facts
        .iter()
        .map(|fact| match fact {
            TuningRow::Recommendation(value) => value.name.as_str(),
            _ => panic!("recommendation"),
        })
        .collect();
    assert_eq!(names, ["PR_1", "PR_2", "PR_3"]);
    let sent = &reader.calls[0].sql;
    // Without the hint or with an order SQL Server reserves up to 28 MB, and in a memory incident the read never gets them.
    assert!(sent.contains("OPTION(MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL)") && !sent.contains("ORDER BY"), "{sent}");
}
#[tokio::test]
async fn forced_plans_are_ordered_by_their_number_here_and_not_on_the_server() {
    let numbered = |plan: i64| replace(&forced_row(), &[("plan_id", Val::Int(plan))]);
    let mut reader = FakeRead::new(vec![Ok(vec![numbered(10), numbered(9), numbered(2)])]);
    let facts = read_kind(&mut reader, Kind::ForcedPlans, &layout(), 3).await.unwrap().unwrap().rows;
    let plans = facts.iter().map(|fact| match fact {
        TuningRow::ForcedPlan(value) => value.plan_id.as_str(),
        _ => panic!("forced plan"),
    });
    assert_eq!(plans.collect::<Vec<_>>(), ["2", "9", "10"]);
    let sent = &reader.calls[0].sql;
    assert!(sent.ends_with("OPTION(MAXDOP 1,LOOP JOIN)") && !sent.contains("ORDER BY"), "{sent}");
}
#[tokio::test]
async fn absent_features_do_not_execute_queries_and_failed_or_oversized_sources_do_not_report_empty_success() {
    let missing = partial_layout(false, &["hints"]);
    let mut reader = FakeRead::new(vec![]);
    assert!(read_kind(&mut reader, Kind::Hints, &missing, 3).await.unwrap().is_none());
    assert!(reader.calls.is_empty());
    let missing = partial_layout(true, &["hints"]);
    let error = read_kind(&mut reader, Kind::Hints, &missing, 3).await.err().unwrap();
    assert_eq!(error.code, culprit_model::ErrorCode::PermissionDenied);
    assert!(error.hint.as_ref().is_some_and(|hint| hint.contains("VIEW DEFINITION")));
    assert!(reader.calls.is_empty(), "hidden metadata must not establish feature absence");
    for reply in [Err(ReadError::Stopped(CollectionStop::TimedOut)), Ok(vec![forced_row(), forced_row()])] {
        let mut reader = FakeRead::new(vec![reply]);
        assert!(read_kind(&mut reader, Kind::ForcedPlans, &layout(), 1).await.is_err());
        assert_eq!(reader.calls.len(), 1);
    }
}
#[tokio::test]
async fn application_tuning_keeps_successful_siblings_and_discards_all_results_if_shutdown_is_unconfirmed() {
    fn replies() -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
        vec![
            Ok(vec![layout_row()]),
            Ok(vec![option_row()]),
            Err(refusal(culprit_model::ErrorCode::PermissionDenied, 300)),
            Ok(vec![forced_row()]),
            Ok(vec![]),
        ]
    }
    let collected = crate::query_store::reads::tuning::read(&mut FakeRead::new(replies())).await;
    let mut coverage = culprit_model::Coverage::default();
    let advice = collected.finish(&mut coverage, "fixture grant hint", SourceShutdown::Quiescent, true).unwrap();
    assert_eq!(advice.automatic_tuning.len(), 1);
    assert_eq!(advice.forced_plans.len(), 1);
    assert!(advice.recommendations.is_empty());
    assert!(coverage.outcomes().iter().any(|outcome| outcome.source == crate::sources::TUNING_RECOMMENDATIONS.name
        && outcome.state == culprit_model::SourceState::Unavailable));
    assert!(
        coverage.outcomes().iter().any(|outcome| outcome.source == crate::sources::TUNING.name
            && outcome.state == culprit_model::SourceState::Partial)
    );
    let collected = crate::query_store::reads::tuning::read(&mut FakeRead::new(replies())).await;
    let mut coverage = culprit_model::Coverage::default();
    assert!(collected.finish(&mut coverage, "fixture grant hint", SourceShutdown::Unconfirmed, true).is_none());
    assert!(
        coverage
            .outcomes()
            .iter()
            .filter(|outcome| outcome.source != crate::sources::TUNING.name)
            .all(|outcome| outcome.state == culprit_model::SourceState::Unavailable)
    );
}

#[tokio::test]
async fn application_plan_scope_requires_visible_positively_unpartitioned_native_layout() {
    for (metadata, partitioned, expected) in [
        (true, false, QueryStoreScope::Local),
        (true, true, QueryStoreScope::Unknown),
        (false, false, QueryStoreScope::Unknown),
        (false, true, QueryStoreScope::Unknown),
    ] {
        let mut reader = FakeRead::new(vec![
            Ok(vec![replace(
                &layout_row(),
                &[("metadata_visibility", Val::Bool(metadata)), ("runtime_replica", Val::Int(i64::from(partitioned)))],
            )]),
            Ok(vec![]),
            Ok(vec![recommendation_row()]),
            Ok(vec![forced_row()]),
            Ok(vec![]),
        ]);
        let collected = crate::query_store::reads::tuning::read(&mut reader).await;
        let advice = collected
            .finish(&mut culprit_model::Coverage::default(), "fixture grant", SourceShutdown::Quiescent, true)
            .unwrap();
        assert_eq!(advice.plan_scope, expected);
        assert_eq!(advice.recommendations.len(), 1);
        assert_eq!(advice.forced_plans.len(), 1, "unknown scope must not erase independently measured facts");
        assert_eq!(reader.calls.len(), 5, "scope qualification shares the existing native layout read");
    }
    let absent = partial_layout(false, &["query_store", "runtime_replica"]);
    assert_eq!(absent.plan_scope(), QueryStoreScope::Unknown);
    assert!(LAYOUT.contains("sys.query_store_runtime_stats"));
    assert!(!forced_plans_sql(true).contains("query_store_plan_forcing_locations"));
}

#[tokio::test]
async fn shared_recommendation_interpretation_requires_finite_means_and_exact_native_aborted_counts() {
    let facts =
        read_kind(&mut FakeRead::new(vec![Ok(vec![recommendation_row()])]), Kind::Recommendations, &layout(), 3)
            .await
            .unwrap()
            .unwrap()
            .rows;
    let TuningRow::Recommendation(native) = &facts[0] else { panic!("native recommendation") };
    for (bad, good, expected) in [
        (Some(10.0), Some(2.5), Some(0.75)),
        (Some(10.0), Some(20.0), Some(0.0)),
        (Some(0.0), Some(0.0), None),
        (None, Some(2.5), None),
        (Some(10.0), None, None),
        (Some(f64::INFINITY), Some(2.5), None),
        (Some(10.0), Some(f64::NAN), None),
        (Some(10.0), Some(-1.0), None),
    ] {
        let mut value = native.as_ref().clone();
        value.regressed.avg_cpu_us = bad;
        value.recommended.avg_cpu_us = good;
        assert_eq!(value.estimated_cpu_reduction(), expected);
    }
    assert!(
        native.regressed_has_more_aborted_executions(),
        "adjacent integers above2^53 are compared before floating conversion"
    );
    let mut reversed = native.as_ref().clone();
    std::mem::swap(&mut reversed.regressed.aborted, &mut reversed.recommended.aborted);
    assert!(!reversed.regressed_has_more_aborted_executions());
    reversed.regressed.aborted = None;
    assert!(!reversed.regressed_has_more_aborted_executions(), "missing is not a measured zero");
}
