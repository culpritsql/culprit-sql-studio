use super::*;
use crate::activity::reads::held::memory::fixture::{closed, set_shutdown};
use crate::activity::reads::held::tempdb::fixture::{reader, replies, task};
use culprit_model::SourceState;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn opt_in_spec_successful_native_task_rows_remain_provisional_until_confirmed_close() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut reader = reader(replies(vec![task(0)]));
        set_shutdown(&mut reader, shutdown);
        let (snapshot, coverage) = collect_from(&mut reader).await;
        assert_eq!(coverage.outcomes()[0].source, sources::TASK_SPACE.name);
        assert_eq!(closed(&reader), 1);
        assert_eq!(snapshot.is_some(), shutdown == SourceShutdown::Quiescent);
        assert_eq!(
            coverage.outcomes()[0].state,
            if shutdown == SourceShutdown::Quiescent { SourceState::Collected } else { SourceState::Unavailable }
        );
    }
}
