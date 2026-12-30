use crate::query_store::reads::tuning::native::fixture::{forced_row, layout_row, recommendation_row, replica_rows};
use crate::query_store::reads::tuning::{Kind, Layout};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use crate::workload_advice::QueryStoreScope;
use crate::workload_advice::capture::TuningRow;

#[tokio::test]
async fn native_tuning_points_keep_rows_of_an_unknown_plan_scope_partial_and_no_row_leaves_nothing_open() {
    for partitioned in [false, true] {
        let layout = replace(&layout_row(), &[("runtime_replica", Val::Int(i64::from(partitioned)))]);
        let mut metadata = FakeRead::new(vec![Ok(vec![layout]), Ok(replica_rows(2))]);
        let layout = Layout::read(&mut metadata).await.unwrap();
        assert_eq!(metadata.calls.len(), 1 + usize::from(partitioned));
        for (kind, row) in [(Kind::Recommendations, recommendation_row()), (Kind::ForcedPlans, forced_row())] {
            for rows in [vec![row], Vec::new()] {
                let count = rows.len();
                let mut reader = FakeRead::new(vec![Ok(rows)]);
                let records = crate::query_store::reads::tuning::read_kind(&mut reader, kind, &layout, 10)
                    .await
                    .unwrap()
                    .expect("supported native source")
                    .rows;
                assert_eq!(records.len(), count);
                let is_complete = !partitioned || records.is_empty();
                assert_eq!(kind.has_complete_attribution(&records), is_complete, "{kind:?}");
                for record in records {
                    let scope = match &record {
                        TuningRow::Recommendation(value) => &value.plan_scope,
                        TuningRow::ForcedPlan(value) => &value.plan_scope,
                        _ => panic!("native plan fact"),
                    };
                    assert_eq!(*scope, if partitioned { QueryStoreScope::Unknown } else { QueryStoreScope::Local });
                    assert_eq!(record.evidence().attribution_is_complete(), !partitioned);
                    assert!(record.evidence().is_valid(), "positive facts stay usable as independent native context");
                }
                assert_eq!(reader.calls.len(), 1, "scope qualification never adds native queries");
            }
        }
    }
}
