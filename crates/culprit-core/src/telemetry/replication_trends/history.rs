//! Select the consecutive captures needed to distinguish a single increase from sustained replication pressure.
use super::{replication_scope_complete, replication_trend_context};
use crate::telemetry::CollectionDescription;
use chrono::{DateTime, Utc};
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub const REPLICATION_PRESSURE_CAPTURE_COUNT: u32 = 3;

#[derive(Debug, PartialEq, Eq)]
pub enum ReplicationHistoryBoundary {
    AmbiguousClock,
    OutsideWindow,
    ChangedRole,
    UnqualifiedCapture,
}

/// Indices into the caller's bounded roster, nearest first. A boundary preserves any already established pair.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReplicationHistory {
    pub preceding: Vec<usize>,
    pub boundary: Option<ReplicationHistoryBoundary>,
}

struct CaptureWindow {
    index: usize,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    qualified: bool,
    writable: Option<bool>,
}

impl ReplicationHistory {
    pub fn select<'a>(
        anchor: &CollectionDescription,
        candidates: impl IntoIterator<Item = (usize, &'a CollectionDescription)>,
    ) -> Result<Self> {
        let mut history = Self::default();
        let Some(owner) = replication_trend_context(anchor).filter(|_| replication_scope_complete(anchor)) else {
            history.boundary = Some(ReplicationHistoryBoundary::UnqualifiedCapture);
            return Ok(history);
        };
        let mut windows = Vec::new();
        let start = super::super::identity::parse_utc_instant(&owner.observed_from)?;
        let end = super::super::identity::parse_utc_instant(&owner.observed_until)?;
        for (index, source) in candidates {
            if source.source != anchor.source || source.target != anchor.target || source.partition != anchor.partition
            {
                continue;
            }
            let Some(header) = source.observation.snapshot() else { continue };
            let from = super::super::identity::parse_utc_instant(&header.observed_from)?;
            let until = super::super::identity::parse_utc_instant(&header.observed_until)?;
            if until < from {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            if from > end {
                continue;
            }
            let context = replication_trend_context(source);
            windows.push(CaptureWindow {
                index,
                from,
                until,
                qualified: context.is_some() && replication_scope_complete(source),
                writable: context.and_then(|context| context.database_writable),
            });
        }
        windows.sort_unstable_by_key(|window| window.until);
        let mut cursor = start;
        while history.preceding.len() + 1 < REPLICATION_PRESSURE_CAPTURE_COUNT as usize {
            let Some(window) = windows.pop() else { break };
            let boundary = if window.until >= cursor {
                Some(ReplicationHistoryBoundary::AmbiguousClock)
            } else if (cursor - window.until).to_std().is_ok_and(|age| age > culprit_protocol::MAX_COUNTER_HISTORY_SPAN)
            {
                Some(ReplicationHistoryBoundary::OutsideWindow)
            } else if windows.last().is_some_and(|older| older.until >= window.from) {
                Some(ReplicationHistoryBoundary::AmbiguousClock)
            } else if !window.qualified {
                Some(ReplicationHistoryBoundary::UnqualifiedCapture)
            } else if window.writable != owner.database_writable {
                Some(ReplicationHistoryBoundary::ChangedRole)
            } else {
                None
            };
            if boundary.is_some() {
                history.boundary = boundary;
                break;
            }
            history.preceding.push(window.index);
            cursor = window.from;
        }
        Ok(history)
    }
}
