//! The explicit scan and fleet dataset use the same bounded native reader. No default live poll reads headers.
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::NativeRead,
    sources,
};
use culprit_model::Coverage;
use culprit_mssql_knowledge::request_work::page_waits::NativePageWaitSnapshot;
pub(crate) use culprit_mssql_knowledge::request_work::page_waits::budget::bounded_budget;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use std::sync::Arc;

pub(crate) async fn collect(
    pool: Arc<Pool>,
    requested: bool,
    include_shared: bool,
    host: String,
    port: u16,
) -> (Option<NativePageWaitSnapshot>, Coverage) {
    if !requested {
        let mut coverage = Coverage::default();
        coverage.not_applicable(
            &sources::PAGE_WAIT_TARGETS,
            culprit_model::message!("provider.page_wait_targets.not_requested"),
        );
        return (None, coverage);
    }
    let options =
        ReadOptions { budget: bounded_budget(&CollectionBudget::default()), identity: IdentityDetail::Endpoint };
    match crate::activity::open(pool, options, host, port) {
        Ok(mut reader) => collect_from(&mut reader, include_shared).await,
        Err(error) => {
            let mut coverage = Coverage::default();
            coverage.source_failed(&sources::PAGE_WAIT_TARGETS, &error);
            (None, coverage)
        }
    }
}

pub(crate) async fn collect_from<R: NativeRead>(
    reader: &mut ActivityReader<R>,
    include_shared: bool,
) -> (Option<NativePageWaitSnapshot>, Coverage) {
    let result = reader.capture_scan_page_wait_targets(include_shared).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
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
