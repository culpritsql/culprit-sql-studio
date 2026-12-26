use super::*;
use crate::query_store::reads::fixture::summary_row;
use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::window_sql::fixture::{layout_row, open_row, row};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::{FakeRead, refusal};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::{Coverage, ErrorCode, SourceState};
use culprit_protocol::wait_semantics::WaitCaptureState;
use culprit_protocol::{CollectionStop, SourceShutdown};

#[tokio::test]
async fn a_plan_whose_executions_cannot_be_read_is_left_out_and_never_counted_as_unused() {
    let plan = |id, executions| {
        let id = Val::Int(id);
        replace(&summary_row(), &[("plan_id", id.clone()), ("definition_plan_id", id), ("executions", executions)])
    };
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout_row()]),
        Ok(vec![row()]),
        Ok(vec![plan(4, Val::Int(2)), plan(5, Val::Int(-2))]),
    ]));
    let runtime = reader.summary(60).await.unwrap();
    assert_eq!(runtime.iter().map(|plan| plan.plan_id.as_str()).collect::<Vec<_>>(), ["4"]);
    let [gap] = reader.unread_counts() else { panic!("{:?}", reader.unread_counts()) };
    assert_eq!((gap.column.as_str(), gap.rows, gap.rows_left_out), ("executions", 1, true));
}

#[tokio::test]
async fn current_wait_mode_changes_retain_valid_runtime_and_only_qualify_wait_source_coverage() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout_row()]),
        Ok(vec![row()]),
        Ok(vec![summary_row()]),
        Ok(vec![replace(&row(), &[("wait_stats_capture_mode_desc", Val::Text("OFF".into()))])]),
    ]));
    let runtime = reader.summary(60).await.unwrap();
    let mut coverage = Coverage::default();
    verify_runtime_window(&mut reader, &mut coverage).await.unwrap();
    assert_eq!(runtime[0].moments.executions, 2);
    assert_eq!(runtime[0].moments.duration_us, 4000.0);
    let window = reader.window(60).await.unwrap();
    assert!(window.retained && window.end.is_some() && window.hours == 1.0);
    assert_eq!(window.capture, WaitCaptureState::Disabled);
    let outcomes = coverage.outcomes();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].source, crate::sources::QUERY_WAITS.name);
    assert_eq!(outcomes[0].state, SourceState::Partial);
    assert_eq!(reader.queries(), 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_interval_that_could_not_be_read_leaves_the_timeline_out_and_nothing_else() {
    let refused = || Err(refusal(ErrorCode::PermissionDenied, 300));
    let interval = || Ok(vec![super::fixture::interval_row(15)]);
    let total = || {
        let summary = summary_row();
        let mut values: Vec<_> = summary.columns().map(|(name, value)| (name, value.clone())).collect();
        values.extend([("bucket", Val::Int(1_753_176)), ("total_ms", Val::Float(4.0))]);
        Ok(vec![NativeRow::of(&values)])
    };
    for (replies, collected) in
        [(vec![interval(), total()], true), (vec![refused()], false), (vec![interval(), refused()], false)]
    {
        let mut script = vec![Ok(vec![layout_row()]), Ok(vec![row()]), Ok(vec![summary_row()])];
        script.extend(replies);
        let expected_reads = script.len();
        let mut reader = Reader::new(FakeRead::new(script));
        reader.summary(60).await.unwrap();
        let window = reader.window(60).await.unwrap();
        let mut coverage = Coverage::default();
        let (timeline, trends) = read_trends(&mut reader, 60, &window, &[], &mut coverage).await.unwrap();
        assert_eq!(timeline.is_some(), collected);
        assert!(trends.is_empty());
        assert_eq!(reader.queries() as usize, expected_reads);
        let gaps: Vec<_> = coverage.outcomes().iter().map(|gap| (gap.source.to_string(), gap.state)).collect();
        let gap = (crate::sources::QUERY_STORE_TIMELINE.name.to_owned(), SourceState::Unavailable);
        assert_eq!(gaps, if collected { vec![] } else { vec![gap] });
    }
}

#[tokio::test]
async fn missing_native_runtime_membership_is_an_error_and_stops_further_statistics() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout_row()]),
        Ok(vec![row()]),
        Ok(vec![replace(&row(), &[("intervals_retained", Val::Int(0))])]),
        Ok(vec![]),
    ]));
    reader.window(60).await.unwrap();
    let mut coverage = Coverage::default();
    let error = verify_runtime_window(&mut reader, &mut coverage).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(coverage.outcomes().is_empty(), "an invalid runtime population is not usable partial statistics");
    assert!(reader.window(60).await.is_err());
    assert!(reader.summary(60).await.is_err());
    assert!(SqlServerSession::query(&mut reader, "SELECT /* culprit */ 1", vec![], 1).await.is_err());
    assert_eq!(reader.queries(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn verification_failures_propagate_without_followup_or_a_stale_denominator() {
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut native =
            FakeRead::new(vec![Ok(vec![layout_row()]), Ok(vec![row()]), Err(ReadError::Stopped(stop)), Ok(vec![])]);
        if stop == CollectionStop::CancellationUnconfirmed {
            native.shutdown = SourceShutdown::Unconfirmed;
        }
        let expected_shutdown = native.shutdown;
        let mut reader = Reader::new(native);
        reader.window(60).await.unwrap();
        let error = verify_runtime_window(&mut reader, &mut Coverage::default()).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert!(reader.window(60).await.is_err());
        assert!(reader.summary(60).await.is_err());
        assert_eq!(reader.queries(), 3);
        assert_eq!(reader.close().await, expected_shutdown);
    }
}

#[tokio::test]
async fn final_runtime_verification_keeps_native_subsecond_bounds_for_rate_denominators() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout_row()]),
        Ok(vec![open_row("2020-01-01T06:00:00.0500000Z", 0.05)]),
        Ok(vec![open_row("2020-01-01T06:00:00.2000000Z", 0.2)]),
    ]));
    reader.window(60).await.unwrap();
    let mut coverage = Coverage::default();
    verify_runtime_window(&mut reader, &mut coverage).await.unwrap();
    let window = reader.window(60).await.unwrap();
    assert_eq!(window.end.as_deref(), Some("2020-01-01T06:00:00.2000000Z"));
    assert_eq!(window.hours, 0.2 / 3600.0);
    assert!(coverage.outcomes().is_empty());
    assert_eq!(reader.queries(), 3);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
