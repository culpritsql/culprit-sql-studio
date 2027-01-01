use super::fixture::row;
use super::*;
use crate::replication::reads::authority::fixture::layout;
use crate::replication::reads::selection;
use crate::replication::reads::selection::fixture::owner;
use crate::replication::samples::OwnedSample;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Counter, coverage::WhyPartial};
use culprit_protocol::{CollectionStop, SourceShutdown};

#[tokio::test]
async fn original_local_rows_preserve_null_group_ids_and_exact_progress_without_ag_catalog_or_quorum_claims() {
    let owner = owner().await;
    let layout = layout(&owner).await;
    let mut reader = FakeRead::new(vec![Ok(vec![row()])]);
    let (part, at) = read(&mut reader, &owner, &layout, 1).await.unwrap();
    assert!(at.is_some());
    let Part::Observed { facts, why_partial, .. } = part else { panic!() };
    assert_eq!(facts.len(), 1);
    assert_eq!(why_partial, Some(WhyPartial::OneReplica));
    let OwnedSample::AzureLocal(point) = &facts[0] else { panic!() };
    assert!(point.group_id.is_none() && point.group_database_id.is_none());
    assert_eq!(point.progress.log_send_queue_kb, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.progress.redo_queue_kb, Some(Counter::new(0)));
    assert_eq!(reader.queries(), 1);
    assert_eq!(reader.calls[0].limit, 2);
    let sql = &reader.calls[0].sql;
    assert!(sql.contains("database_id=@database_id AND is_local=1 AND replica_id=@observer"));
    assert!(sql.contains("@database_id int=DB_ID()"));
    assert!(!sql.contains("quorum_"));
    assert!(!sql.contains("SELECT TOP(2) *"));
    assert!(!sql.contains("sys.availability_groups"));
    assert!(!sql.contains("sys.availability_replicas"));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn foreign_native_database_replica_role_clock_and_ambiguous_local_rows_refuse_publication() {
    let owner = owner().await;
    let layout = layout(&owner).await;
    for change in [
        "database_id",
        "selected_database_id",
        "replica_id",
        "observer_replica_id",
        "is_local",
        "updateability",
        "observed_at",
    ] {
        let value = match change {
            "database_id" | "selected_database_id" => Val::Int(8),
            "is_local" => Val::Int(0),
            "updateability" => Val::Text("READ_ONLY".into()),
            "observed_at" => Val::Text("2019-01-01T00:00:00Z".into()),
            _ => Val::Text("11111111-1111-1111-1111-111111111111".into()),
        };
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&row(), &[(change, value)])])]);
        assert!(read(&mut reader, &owner, &layout, 1).await.is_err(), "{change}");
        assert_eq!(reader.queries(), 1);
    }
    let mut reader = FakeRead::new(vec![Ok(vec![row(), row()])]);
    assert!(read(&mut reader, &owner, &layout, 1).await.is_err());
}
#[tokio::test]
async fn a_missing_local_row_is_unavailable_evidence_and_never_an_empty_answer() {
    let owner = owner().await;
    let layout = layout(&owner).await;
    let row = row();
    let values = row
        .columns()
        .map(|(name, value)| {
            let value =
                if matches!(name, "selected_database_id" | "observer_replica_id" | "observed_at" | "updateability") {
                    value.clone()
                } else if name == "state_present" {
                    Val::Int(0)
                } else {
                    Val::Null
                };
            (name, value)
        })
        .collect::<Vec<_>>();
    let empty = NativeRow::of(&values);
    let mut reader = FakeRead::new(vec![Ok(vec![empty.clone()])]);
    let (part, at) = read(&mut reader, &owner, &layout, 1).await.unwrap();
    assert!(at.is_none());
    let (rows, coverage) = selection::SelectedRead { parts: vec![part] }.into_records(true, None);
    assert!(rows.is_empty());
    assert_eq!(coverage[0].state, culprit_model::SourceState::Unavailable);
    assert_eq!(coverage[0].error_code, Some(ErrorCode::NotFound));
    assert_eq!((coverage[0].refused.as_ref(), coverage[0].stopped), (None, None), "nothing in the answer was wrong");
    let mut reader = FakeRead::new(vec![Ok(vec![replace(&empty, &[("redo_queue_kb", Val::Int(0))])])]);
    assert!(read(&mut reader, &owner, &layout, 1).await.is_err());
}
#[tokio::test]
async fn permission_layout_and_caller_exhaustion_remain_independent_but_terminal_errors_never_continue() {
    let owner = owner().await;
    let mut layout = layout(&owner).await;
    let mut reader = FakeRead::new(vec![Ok(vec![crate::replication::reads::fixture::unavailable(229)])]);
    assert!(matches!(read(&mut reader, &owner, &layout, 1).await.unwrap().0, Part::Unavailable { .. }));
    assert_eq!(reader.queries(), 1);
    layout.local_state_columns = 0;
    let mut reader = FakeRead::new(vec![]);
    assert!(matches!(read(&mut reader, &owner, &layout, 1).await.unwrap().0, Part::Unavailable { .. }));
    assert_eq!(reader.queries(), 0);
    let mut reader = FakeRead::new(vec![]);
    assert!(matches!(read(&mut reader, &owner, &layout, 0).await.unwrap().0, Part::Unavailable { .. }));
    assert_eq!(reader.queries(), 0);
    layout.local_state_columns = authority::LOCAL_STATE_COLUMNS;
    for stop in [
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
    ] {
        let mut reader = FakeRead::new(vec![Err(ReadError::Stopped(stop))]);
        assert_eq!(CollectionStop::from_error(&read(&mut reader, &owner, &layout, 1).await.err().unwrap()), stop);
        assert_eq!(reader.queries(), 1);
    }
}
