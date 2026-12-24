//! Time that no read covers any more. A command lists it while the collector runs.
use super::{JOURNAL_VERSION, MAX_CHECKPOINT_BYTES, state_failed};
use crate::failure::journal_failure;
use crate::journal_open::{SCHEDULE_JOURNAL_FILENAME, inspection_lock, read_only};
use culprit_model::{Result, locate_error};
use culprit_protocol::FleetGapPage;
use rusqlite::{Connection, params};
use std::{path::Path, time::Duration};

const MAX_PAGE_ROWS: u32 = 500;
const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// A running collector writes in the same file, and each of its writes is short.
const WAIT_FOR_COLLECTOR: Duration = Duration::from_secs(5);

/// The gaps recorded in the state directory of a collector, the oldest record first. `after` is the cursor of the
/// page before.
pub fn recorded_gaps(directory: &Path, after: Option<&str>, limit: u32) -> Result<FleetGapPage> {
    let path = directory.join(SCHEDULE_JOURNAL_FILENAME);
    let idle = inspection_lock(&path);
    let journal = read_only(&path, idle.is_some(), state_failed)?;
    let failed = |error| journal_failure(locate_error!(state_failed()), &error);
    journal.busy_timeout(WAIT_FOR_COLLECTOR).map_err(failed)?;
    let version: i64 = journal.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(failed)?;
    if version != JOURNAL_VERSION {
        return Err(locate_error!(state_failed()));
    }
    page(&journal, after, limit)
}

pub(super) fn page(journal: &Connection, after: Option<&str>, limit: u32) -> Result<FleetGapPage> {
    let after = after.unwrap_or("0").parse::<i64>().map_err(|_| locate_error!(state_failed()))?;
    if !(1..=MAX_PAGE_ROWS).contains(&limit) || after < 0 {
        return Err(locate_error!(state_failed()));
    }
    let failed = |error| journal_failure(locate_error!(state_failed()), &error);
    let mut statement = journal
        .prepare("SELECT ordinal,event_json FROM gaps WHERE ordinal>?1 ORDER BY ordinal LIMIT ?2")
        .map_err(failed)?;
    let rows = statement
        .query_map(params![after, limit + 1], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
        .map_err(failed)?;
    let mut page = FleetGapPage { gaps: Vec::new(), cursor: after.to_string(), more: false };
    let mut bytes = 0usize;
    for row in rows {
        let (ordinal, json) = row.map_err(failed)?;
        if json.len() > MAX_CHECKPOINT_BYTES {
            return Err(locate_error!(state_failed()));
        }
        if page.gaps.len() == limit as usize || bytes + json.len() > MAX_PAGE_BYTES {
            page.more = true;
            break;
        }
        bytes += json.len();
        page.gaps.push(serde_json::from_str(&json).map_err(|_| locate_error!(state_failed()))?);
        page.cursor = ordinal.to_string();
    }
    Ok(page)
}
