//! InnoDB's latest report is a retained buffer, never a complete history. Native row contents are not exported.
use super::*;
use crate::read::QueryRead;
use culprit_model::{format::epoch_seconds, plan::digest};
use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
use culprit_protocol::{DeadlockEvent, EventHistoryDescription};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};

const MAX_DEADLOCK_ROWS: u32 = 16;
// Seven owned setup phases, five metadata phases at each bound (observe before/after + verify),
// plus SHOW ENGINE INNODB STATUS and @@system_time_zone.
const MAX_DEADLOCK_QUERIES: u32 = 25;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 4 * 1024 * 1024;

pub(super) fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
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

struct Reader {
    connector: Arc<Connector>,
    io: ReadSession,
    metadata: Option<Metadata>,
    from: String,
    until: String,
}
pub(super) fn source(connector: Arc<Connector>, request: &CollectionRequest) -> Result<MysqlSource> {
    open(connector, request, None)
}
pub(super) fn profile_source(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    profile: &SourceProfileAdmission,
) -> Result<MysqlSource> {
    if bounded_budget(&request.budget) != request.budget {
        return Err(native::invalid());
    }
    open(connector, request, Some(culprit_core::read_adapter::SourceProfileGuard::new(request, profile)?))
}
fn open(
    connector: Arc<Connector>,
    request: &CollectionRequest,
    profile: Option<culprit_core::read_adapter::SourceProfileGuard>,
) -> Result<MysqlSource> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::DeadlockHistory { from, until } = &request.selection else {
        return Err(native::invalid());
    };
    crate::probe::database_of(&connector)?;
    let mut request = request.clone();
    request.budget = bounded_budget(&request.budget);
    let connector = profile.map_or_else(
        || connector.clone(),
        |profile| Arc::new(connector.with_profile(crate::builtin_safety::native_profile(profile))),
    );
    let reader = Reader {
        io: ReadSession::new(connector.clone(), request.budget.clone(), Scope::Server),
        connector,
        metadata: None,
        from: from.clone(),
        until: until.clone(),
    };
    Ok(MysqlSource::Frozen { request: Box::new(request), reader: Box::new(reader) })
}
#[async_trait::async_trait]
impl NativeFrozenCapture for Reader {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.connector.check_profile()?;
        let meta = metadata::read(&mut self.io, &self.connector).await?;
        if self.connector.profile().is_some() {
            settings_profile::verify_metadata(&meta, self.connector.profile())?;
        }
        let rows = self.io.read(crate::deadlocks::LATEST_SQL, vec![], 2).await?;
        if rows.len() != 1 {
            return Err(native::invalid());
        }
        let status = native::text(&rows[0], "status")?;
        let mut records = vec![];
        if let Some(buffer) = crate::native_plan::deadlocks::latest_section(&status) {
            let zones = self.io.read("SELECT @@system_time_zone AS system_zone", vec![], 1).await?;
            let utc = zones
                .first()
                .map(|row| native::text(row, "system_zone"))
                .transpose()?
                .is_some_and(|zone| matches!(zone.as_str(), "UTC" | "GMT"));
            // A local time in a repeated DST hour is ambiguous. Do not turn today's UTC offset into historical proof.
            if !utc {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let databases = crate::native_plan::deadlocks::native_databases(buffer)?;
            if databases.contains(&meta.connection.database_name) {
                for (ordinal, graph) in
                    crate::native_plan::deadlocks::parse_innodb_status(buffer, true).into_iter().enumerate()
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
                    event.redact_for_grammar(self.connector.owner.grammar());
                    if !event.is_valid() {
                        return Err(native::invalid());
                    }
                    records.push(event);
                }
            }
        }
        let after = metadata::read(&mut self.io, &self.connector).await?;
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
        self.metadata = Some(meta);
        Ok(FrozenCapture::Deadlocks { database, history, events: records })
    }

    async fn verify(&mut self) -> Result<bool> {
        self.connector.check_profile()?;
        let after = metadata::read(&mut self.io, &self.connector).await?;
        if self.connector.profile().is_some() {
            settings_profile::verify_metadata(&after, self.connector.profile())?;
        }
        Ok(self.metadata.as_ref().is_some_and(|before| before.same_source(&after)))
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
