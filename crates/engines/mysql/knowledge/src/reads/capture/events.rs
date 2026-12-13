use culprit_protocol::CollectionBudget;

const MAX_DEADLOCK_ROWS: u32 = 16;
// Seven owned setup phases, five metadata phases at each bound (observe before/after + verify),
// plus SHOW ENGINE INNODB STATUS and @@system_time_zone.
const MAX_DEADLOCK_QUERIES: u32 = 25;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 4 * 1024 * 1024;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_DEADLOCK_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_DEADLOCK_ROWS).min(budget.max_snapshot_rows);
    budget.max_pages = budget.max_pages.min(MAX_DEADLOCK_ROWS);
    budget.page_bytes = budget.page_bytes.min(MAX_PAGE_BYTES);
    budget.total_bytes = budget.total_bytes.min(MAX_TOTAL_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
    budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
    budget.max_queries = budget.max_queries.min(MAX_DEADLOCK_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}

use super::{database::DatabaseQuery, profile::CaptureHost};
use crate::reads::{
    acquire::{deadlocks, native_plan},
    native::metadata::Metadata,
};
use crate::{
    frozen_capture::FrozenCapture,
    reads::{
        native::{self, metadata},
        session::QueryRead,
    },
};
use culprit_model::Result;
use culprit_model::{format::epoch_seconds, plan::digest};
use culprit_protocol::CollectionStop;
use culprit_protocol::{DeadlockEvent, EventHistoryDescription};
pub struct DeadlockHistory {
    pub from: String,
    pub until: String,
}
impl DatabaseQuery for DeadlockHistory {
    type Context = Metadata;
    fn budget(requested: &CollectionBudget) -> CollectionBudget {
        bounded_budget(requested)
    }
    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        _budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        host.check_profile()?;
        let meta = metadata::read(reader, host.target()).await?;
        if host.profile().is_some() {
            super::settings_profile::verify_metadata(&meta, host.profile())?;
        }
        let rows = reader.read(deadlocks::LATEST_SQL, vec![], 2).await?;
        if rows.len() != 1 {
            return Err(native::invalid());
        }
        let status = native::text(&rows[0], "status")?;
        let mut records = vec![];
        if let Some(buffer) = native_plan::deadlocks::latest_section(&status) {
            let zones = reader.read(crate::instance::SYSTEM_TIME_ZONE_SQL, vec![], 1).await?;
            let utc = zones.first().map(crate::instance::is_utc_system_zone).transpose()?.unwrap_or(false);
            // A local time in a repeated DST hour is ambiguous. Do not turn today's UTC offset into historical proof.
            if !utc {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let databases = native_plan::deadlocks::native_databases(buffer)?;
            if databases.contains(&meta.connection.database_name) {
                for (ordinal, graph) in
                    native_plan::deadlocks::parse_innodb_status(buffer, true).into_iter().enumerate()
                {
                    let at = graph.at.ok_or_else(native::invalid)?;
                    let instant = epoch_seconds(&at).ok_or_else(native::invalid)?;
                    let start = epoch_seconds(&self.from).ok_or_else(native::invalid)?;
                    let end = epoch_seconds(&self.until).ok_or_else(native::invalid)?;
                    if !(start <= instant && instant < end) {
                        continue;
                    }
                    let mut event = DeadlockEvent {
                        position: digest(buffer.as_bytes()),
                        file_id: digest(b"innodb-status-latest-deadlock-buffer"),
                        // Actual byte offset in the native SHOW ENGINE response; file_id names the retained buffer.
                        file_offset: status.find(buffer).ok_or_else(native::invalid)?.to_string(),
                        graph_ordinal: ordinal as u32,
                        at,
                        processes: graph.processes,
                        resources: graph.resources,
                        pattern: graph.pattern,
                    };
                    event.redact_in(host.owner().spec());
                    if !event.is_valid() {
                        return Err(native::invalid());
                    }
                    records.push(event);
                }
            }
        }
        let after = metadata::read(reader, host.target()).await?;
        if !meta.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let database = meta.connection.database.clone();
        let history = EventHistoryDescription {
            from: self.from.clone(),
            until: self.until.clone(),
            observed_at: after.connection.at,
            retained_from: None,
            history_complete: false,
            unavailable_error: None,
        };

        Ok((FrozenCapture::Deadlocks { database, history, events: records }, meta))
    }
    async fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> Result<bool> {
        host.check_profile()?;
        let after = metadata::read(reader, host.target()).await?;
        if host.profile().is_some() {
            super::settings_profile::verify_metadata(&after, host.profile())?;
        }
        Ok(before.same_source(&after))
    }
}
