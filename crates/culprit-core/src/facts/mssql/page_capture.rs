//! Bind the observed request while preserving the original native page and task evidence.
use super::bind_activity_point;
use crate::telemetry::{PageWaitObservation, PageWaitSnapshot};
use culprit_mssql::request_work::page_waits::{NativePageWait, NativePageWaitSnapshot};

pub fn bind_page_wait(row: NativePageWait) -> PageWaitObservation {
    row.map_request(bind_activity_point)
}

pub fn bind_page_wait_snapshot(read: NativePageWaitSnapshot) -> PageWaitSnapshot {
    PageWaitSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(bind_page_wait).collect(),
    }
}
