//! A failed flush can appear in both query_log and asynchronous_insert_log.
//! Link only an unambiguous native execution from this same capture. Keep all original records.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// Only declared outcomes can contribute to a finding or be repeated as engine vocabulary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AsyncInsertStatus {
    Ok,
    ParsingError,
    FlushError,
}

impl ClickHouseAsyncInsert {
    pub(crate) fn outcome(&self) -> Option<AsyncInsertStatus> {
        match self.status.as_str() {
            "Ok" => Some(AsyncInsertStatus::Ok),
            "ParsingError" => Some(AsyncInsertStatus::ParsingError),
            "FlushError" => Some(AsyncInsertStatus::FlushError),
            _ => None,
        }
    }

    pub(crate) fn failed_flush(&self) -> bool {
        self.outcome() == Some(AsyncInsertStatus::FlushError)
    }
}

#[derive(Default)]
pub struct ClickHouseInsertFailures {
    represented: BTreeSet<NativeIdentity>,
}

impl ClickHouseInsertFailures {
    pub fn from_capture<'a>(points: impl Iterator<Item = &'a ClickHouseObservation>) -> Self {
        let mut failures = BTreeMap::<_, Vec<_>>::new();
        let mut attempts = Vec::new();
        for point in points {
            match point {
                ClickHouseObservation::Failure(row) if point.incident().is_some() => {
                    failures.entry((&row.node, &row.database, &row.query_id)).or_default().push((point, row));
                }
                ClickHouseObservation::AsyncInsert(row) if row.failed_flush() && point.is_valid() => {
                    attempts.push((point, row));
                }
                _ => {}
            }
        }
        let mut represented = BTreeSet::new();
        for (attempt, row) in attempts {
            let Some(flushed) = row.flushed_us.filter(|at| *at >= row.queued_us) else { continue };
            let terminal = |id| {
                let candidates = failures.get(&(&row.node, &row.database, id))?;
                let mut matches = candidates.iter().filter(|(_, failure)| {
                    failure.started_us <= flushed
                        && failure.ended_us >= row.queued_us
                        && failure.tables.contains(&format!("{}.{}", row.database, row.table))
                });
                let first = matches.next()?;
                matches.next().is_none().then_some(first)
            };
            let flush = row.flush_query_id.as_ref().and_then(terminal);
            let client = terminal(&row.query_id);
            if let Some((_, cause)) = flush {
                represented.insert(attempt.identity());
                if let Some((client_point, client_error)) = client
                    && client_error.query_id != cause.query_id
                    && client_error.exception_code == cause.exception_code
                {
                    represented.insert(client_point.identity());
                }
            } else if client.is_some() {
                represented.insert(attempt.identity());
            }
        }
        Self { represented }
    }

    pub fn is_represented(&self, point: &ClickHouseObservation) -> bool {
        !self.represented.is_empty() && self.represented.contains(&point.identity())
    }
}
