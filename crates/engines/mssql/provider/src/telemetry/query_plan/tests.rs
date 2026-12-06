use super::{NativeRead, QueryPlanPoint, Result, from_reader, invalid_data};
use crate::{
    query_store::tuning::{
        Kind, Layout,
        native::tests::{forced_row, layout_row, recommendation_row},
    },
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_mssql_knowledge::workload_advice::{QueryStoreScope, capture::TuningRow};

#[tokio::test]
async fn native_tuning_points_keep_unknown_plan_scopes_partial_including_empty_reads() {
    for partitioned in [false, true] {
        let mut metadata = FakeRead::new(vec![Ok(vec![replace(
            &layout_row(),
            &[("runtime_replica", Val::Int(i64::from(partitioned)))],
        )])]);
        let layout = Layout::read(&mut metadata).await.unwrap();
        assert_eq!(metadata.calls.len(), 1);
        for (kind, row) in [(Kind::Recommendations, recommendation_row()), (Kind::ForcedPlans, forced_row())] {
            for rows in [vec![row], Vec::new()] {
                let count = rows.len();
                let mut reader = FakeRead::new(vec![Ok(rows)]);
                let records = crate::query_store::tuning::read_kind(&mut reader, kind, &layout, 10)
                    .await
                    .unwrap()
                    .expect("supported native source");
                assert_eq!(records.len(), count);
                assert_eq!(
                    kind.has_complete_attribution(&layout.plan_scope(), &records),
                    !partitioned,
                    "an empty unqualified read does not prove attribution absence"
                );
                for record in records {
                    let scope = match &record {
                        TuningRow::Recommendation(value) => &value.plan_scope,
                        TuningRow::ForcedPlan(value) => &value.plan_scope,
                        _ => panic!("native plan fact"),
                    };
                    assert_eq!(*scope, if partitioned { QueryStoreScope::Unknown } else { QueryStoreScope::Local });
                    assert_eq!(observation.fact.attribution_is_complete(), !partitioned);
                    assert!(observation.is_valid(), "positive facts stay usable as independent native context");
                }
                assert_eq!(reader.calls.len(), 1, "scope qualification never adds native queries");
            }
        }
    }
}

pub(in crate::telemetry) fn fixture<R: NativeRead + 'static>(
    io: R,
    request: &culprit_core::telemetry::CollectionRequest,
) -> Result<Box<dyn culprit_core::telemetry::TelemetrySource>> {
    use culprit_core::telemetry::{CollectionSelection, ReadWorkMetrics, SnapshotDataset};
    let point = [QueryPlanPoint::Tuning, QueryPlanPoint::CacheSummary]
        .into_iter()
        .find(|point| request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(point.dataset())))
        .ok_or_else(invalid_data)?;
    let mut request = request.clone();
    if point == QueryPlanPoint::Tuning {
        request.budget = super::tuning_budget(&request.budget);
    }
    let native = from_reader(io, point, request.budget.max_snapshot_rows, "fixture.invalid".into(), 1433);
    Ok(Box::new(culprit_core::facts::mssql::bind_query_plan_capture(native, point, &request, |work| {
        ReadWorkMetrics::from_mssql_session(work.client, work.session)
    })?))
}
