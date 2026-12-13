//! Cleanup observations must retain their original authority and process through final verification.
use crate::activity::profile::{ActivityBinding, supports_builtin_census};
use crate::cleanup::capture::CleanupRead;
use crate::cleanup::capture::CleanupRow;
use crate::local_source::Context;
use crate::operations::reads::{open_transactions, version_store};
use crate::row::invalid_data;
use crate::session::FrozenDeclaration;
use crate::session::SqlServerSession;
use crate::sources;
use culprit_model::{ObservationBounds, SharedResourceKind, StateSourceCoverage};
use culprit_model::{Result, Source};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};

#[derive(Clone, Copy)]
pub enum CleanupFamily {
    Horizon,
    Tempdb,
    Persistent,
}
impl CleanupFamily {
    pub fn source(self) -> &'static Source {
        match self {
            Self::Horizon => &sources::OPEN_TRANSACTIONS,
            Self::Tempdb => &sources::VERSION_STORE,
            Self::Persistent => &sources::PERSISTENT_VERSION_STORE,
        }
    }
    pub async fn read(self, reader: &mut impl SqlServerSession) -> Result<Option<CleanupRow>> {
        match self {
            Self::Horizon => open_transactions::read(reader, open_transactions::Selection::AllOtherUserSessions)
                .await
                .map(|row| Some(CleanupRow::Horizon(row))),
            Self::Tempdb => version_store::read(reader).await.map(|row| Some(CleanupRow::Tempdb(row))),
            Self::Persistent => version_store::persistent::read(reader)
                .await
                .map(|row| row.map(|row| CleanupRow::Persistent(Box::new(row)))),
        }
    }
}
const FAMILIES: [CleanupFamily; 3] = [CleanupFamily::Horizon, CleanupFamily::Tempdb, CleanupFamily::Persistent];
pub const MAX_RECORDS: u32 = FAMILIES.len() as u32;
// Before/final authority use platform + process + database on this same connection. The family work
// is horizon + tempdb version-store + PVS layout/ADR/optional stats, followed by one native clock.
const AUTHORITY_QUERIES: u32 = 3;
const MAX_FAMILY_QUERIES: u32 = 1 + 1 + 3;
const SNAPSHOT_CLOCK_QUERIES: u32 = 1;
pub const MAX_READER_QUERIES: u32 = 2 * AUTHORITY_QUERIES + MAX_FAMILY_QUERIES + SNAPSHOT_CLOCK_QUERIES;

pub struct Capture {
    host: String,
    port: u16,
    max_rows: u32,
    profile: Option<ActivityBinding>,
    observed: Option<(Context, String)>,
}
impl Capture {
    pub fn new(host: String, port: u16, max_rows: u32, profile: Option<ActivityBinding>) -> Self {
        Self { host, port, max_rows, profile, observed: None }
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = CleanupRead;
    fn check_lifetime<S: SqlServerSession>(&self, io: &S) -> Result<()> {
        if let Some(approval) = &self.profile {
            approval.guard().check_connection(io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CleanupRead> {
        self.observed = None;
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
        }
        let context = Context::read(io, &self.host, self.port).await?;
        require_cleanup_owner(&context)?;
        if matches!(self.profile, Some(ActivityBinding::Builtin(_)))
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
            self.check_lifetime(io)?;
            if records.len() >= self.max_rows as usize {
                return Err(CollectionStop::RowLimit.error());
            }
            let source = family.source().name.to_owned();
            let coverage = match family.read(io).await {
                Ok(Some(row)) => {
                    let coverage = StateSourceCoverage::observed(source, 1, row.complete_scope(context.database_wide));
                    records.push(row);
                    coverage
                }
                Ok(None) => StateSourceCoverage::not_applicable(source),
                Err(error) => crate::session::source_failure(source, error)?,
            };
            sources.push(coverage);
        }
        let (until, _) = crate::session::clock(io).await?;
        if ObservationBounds::new(&context.activity.at, &until).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let read = CleanupRead { context: cleanup_read_context(&context, &until)?, sources, observations: records };
        self.observed = Some((context, until));
        Ok(read)
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
            approval.guard().check_connection(io.connection_generation())?;
        }
        let (original, until) = self.observed.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(io, &self.host, self.port).await?;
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
}
pub fn cleanup_read_context(before: &Context, observed_until: &str) -> Result<NativeReadContext> {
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
    if context.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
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
