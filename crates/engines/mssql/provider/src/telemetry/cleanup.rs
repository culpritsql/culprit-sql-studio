//! Local cleanup facts use the existing database readers and one held native owner. Paging and close
//! remain in FrozenSource; independently unavailable families retain their original coverage.
mod family;
use crate::{SourceReadMetrics, activity::ActivityApproval};
use crate::{
    conn::Pool,
    local_source::Context,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::{ObservationBounds, Result, SharedResourceKind, StateSourceCoverage};
use culprit_mssql_knowledge::{activity::profile::supports_builtin_census, cleanup::capture::CleanupRead};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourcePartition, SourceShutdown};
use culprit_read::NativeFrozenCapture;
pub(super) use family::CleanupFamily;

use std::sync::Arc;

const FAMILIES: [CleanupFamily; 3] = [CleanupFamily::Horizon, CleanupFamily::Tempdb, CleanupFamily::Persistent];
const MAX_RECORDS: u32 = FAMILIES.len() as u32;
// Before/final authority use platform + process + database on this same connection. The family work
// is horizon + tempdb version-store + PVS layout/ADR/optional stats, followed by one native clock.
const AUTHORITY_QUERIES: u32 = 3;
const MAX_FAMILY_QUERIES: u32 = 1 + 1 + 3;
const SNAPSHOT_CLOCK_QUERIES: u32 = 1;
const MAX_READER_QUERIES: u32 = 2 * AUTHORITY_QUERIES + MAX_FAMILY_QUERIES + SNAPSHOT_CLOCK_QUERIES;
pub(super) const MAX_QUERIES: u32 = MAX_READER_QUERIES + ReadSession::SESSION_SETUP_QUERIES;
const MAX_PAGE_BYTES: u32 = 32 * 1024;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_RECORDS),
        page_rows: requested.page_rows.min(MAX_RECORDS),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_PAGE_BYTES),
        max_pages: requested.max_pages.min(MAX_RECORDS),
        max_queries: requested.max_queries.min(MAX_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

pub type CleanupCapture = Box<dyn NativeFrozenCapture<Frame = CleanupRead, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<CleanupCapture> {
    let bounded = bounded_budget(budget);
    if profile.is_some() && bounded != *budget {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    bounded.validate()?;
    let mut io = ReadSession::collection(pool, bounded.clone())?;
    if let Some(approval) = &profile {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(from_reader(io, host, port, bounded.max_snapshot_rows, profile))
}

fn from_reader<R: NativeRead + 'static>(
    io: R,
    host: String,
    port: u16,
    max_rows: u32,
    profile: Option<ActivityApproval>,
) -> CleanupCapture {
    Box::new(CleanupReader { io, host, port, max_rows, profile, observed: None })
}

struct CleanupReader<R> {
    io: R,
    host: String,
    port: u16,
    max_rows: u32,
    profile: Option<ActivityApproval>,
    observed: Option<(Context, String)>,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for CleanupReader<R> {
    type Frame = CleanupRead;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<CleanupRead> {
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
        }
        let context = Context::read(&mut self.io, &self.host, self.port).await?;
        require_cleanup_owner(&context)?;
        if matches!(self.profile, Some(ActivityApproval::Builtin(_)))
            && !supports_builtin_census(context.activity.edition, context.activity.major)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Some(approval) = &self.profile {
            approval
                .guard()
                .bind_native(&cleanup_read_context(&context, &context.activity.at)?, context.connection_generation())?;
        }
        let mut records = Vec::new();
        let mut sources = Vec::new();
        for family in FAMILIES {
            if let Some(approval) = &self.profile {
                approval.guard().check_connection(self.io.connection_generation())?;
            }
            if records.len() >= self.max_rows as usize {
                return Err(CollectionStop::RowLimit.error());
            }
            let source = family.source().name.to_owned();
            let coverage = match family.read(&mut self.io).await {
                Ok(Some(row)) => {
                    let coverage = StateSourceCoverage::observed(source, 1, row.complete_scope(context.database_wide));
                    records.push(row);
                    coverage
                }
                Ok(None) => StateSourceCoverage::not_applicable(source),
                Err(error) => crate::read::source_failure(source, error)?,
            };
            sources.push(coverage);
        }
        let (until, _) = super::native_clock::clock(&mut self.io).await?;
        if ObservationBounds::new(&context.activity.at, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let read = CleanupRead { context: cleanup_read_context(&context, &until)?, sources, observations: records };
        self.observed = Some((context, until));
        Ok(read)
    }
    async fn verify(&mut self) -> Result<bool> {
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
            approval.guard().check_connection(self.io.connection_generation())?;
        }
        let (original, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(&mut self.io, &self.host, self.port).await?;
        if require_cleanup_owner(&after).is_err() {
            return Ok(false);
        }
        let same_owner = if original.is_qualified() {
            original.same_source(&after) && original.completed(&after).is_ok()
        } else {
            !after.is_qualified() && original.same_observed_source(&after)
        };
        if original.database_wide != after.database_wide
            || !same_owner
            || ObservationBounds::new(until, &after.activity.at).is_none()
        {
            return Ok(false);
        }
        if let Some(profile) = &self.profile {
            profile
                .guard()
                .verify_final(&cleanup_read_context(original, &after.activity.at)?, after.connection_generation())?;
        }
        Ok(true)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

fn cleanup_read_context(before: &Context, observed_until: &str) -> Result<NativeReadContext> {
    let partition = if before.is_qualified() { before.source_partition()? } else { SourcePartition::Target };
    let context = NativeReadContext {
        target: before.activity.database.clone().into(),
        partition,
        observed_from: before.activity.at.clone(),
        observed_until: observed_until.into(),
        database_writable: before.activity.writable,
    };
    context.is_valid().then_some(context).ok_or_else(invalid_data)
}

fn require_cleanup_owner(context: &Context) -> Result<()> {
    if context.connection_generation().is_none_or(|generation| generation == 0) {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if context.activity.edition == crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE {
        if context.is_qualified() {
            return Ok(());
        }
        if context.activity.writable == Some(false) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        if context.qualification_error.is_none()
            && context.activity.writable == Some(true)
            && context.activity.database.incarnation.is_some()
            && context.physical_database.is_some()
        {
            return Ok(());
        }
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if !matches!(context.source_instance(), Some(member) if member.kind == SharedResourceKind::Instance) {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    if !context.is_qualified() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}

#[cfg(feature = "native-test-support")]
pub(crate) mod control_fixture;
#[cfg(test)]
mod tests;
