//! The explicit scan and fleet dataset use the same bounded native reader. No default live poll reads headers.
use crate::activity::reads::held::ActivityReader;
use crate::request_work::page_waits::NativePageWaitSnapshot;
use crate::request_work::page_waits::budget::bounded_budget;
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::Coverage;
use culprit_protocol::CollectionBudget;

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    requested: bool,
    include_shared: bool,
) -> (Option<NativePageWaitSnapshot>, Coverage) {
    if !requested {
        let mut coverage = Coverage::default();
        coverage.not_applicable(
            &sources::PAGE_WAIT_TARGETS,
            culprit_model::message!("provider.page_wait_targets.not_requested"),
        );
        return (None, coverage);
    }
    match super::activity(sessions, bounded_budget(&CollectionBudget::default())) {
        Ok(mut reader) => collect_from(&mut reader, include_shared).await,
        Err(error) => {
            let mut coverage = Coverage::default();
            coverage.source_failed(&sources::PAGE_WAIT_TARGETS, &error);
            (None, coverage)
        }
    }
}

pub async fn collect_from<R: SqlServerSession>(
    reader: &mut ActivityReader<R>,
    include_shared: bool,
) -> (Option<NativePageWaitSnapshot>, Coverage) {
    let result = reader.capture_scan_page_wait_targets(include_shared).await;
    let result = culprit_protocol::confirm_shutdown(reader.close().await, result);
    let mut coverage = Coverage::default();
    let snapshot = match result {
        Ok(captured) => {
            coverage.completed(&sources::PAGE_WAIT_TARGETS, captured.snapshot.observations.len());
            // A bounded point population cannot establish continuous coverage or transient latch ownership.
            coverage.partial(
                &sources::PAGE_WAIT_TARGETS,
                culprit_model::message!("provider.mssql.page_wait_targets.partial"),
            );
            if captured.task_visibility_unavailable() {
                coverage.partial(
                    &sources::PAGE_WAIT_TARGETS,
                    culprit_model::message!("provider.mssql.page_wait_targets.task_visibility_unavailable"),
                );
            }
            if captured.limited {
                coverage.partial(
                    &sources::PAGE_WAIT_TARGETS,
                    culprit_model::message!("provider.mssql.page_wait_targets.limited"),
                );
            }
            Some(captured.snapshot)
        }
        Err(error) => {
            coverage.source_failed(&sources::PAGE_WAIT_TARGETS, &error);
            None
        }
    };
    (snapshot, coverage)
}
