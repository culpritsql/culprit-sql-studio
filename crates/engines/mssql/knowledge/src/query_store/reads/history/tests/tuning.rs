use crate::query_store::reads::tuning::native::fixture::{forced_row, layout_row, recommendation_row};
use crate::query_store::reads::tuning::{Kind, Layout};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use crate::workload_advice::QueryStoreScope;
use crate::workload_advice::capture::TuningRow;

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
                let records = crate::query_store::reads::tuning::read_kind(&mut reader, kind, &layout, 10)
                    .await
                    .unwrap()
                    .expect("supported native source")
                    .rows;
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
                    assert_eq!(record.evidence().attribution_is_complete(), !partitioned);
                    assert!(record.evidence().is_valid(), "positive facts stay usable as independent native context");
                }
                assert_eq!(reader.calls.len(), 1, "scope qualification never adds native queries");
            }
        }
    }
}
