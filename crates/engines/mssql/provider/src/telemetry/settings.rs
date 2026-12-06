//! One observed database, one held reader and independent coverage for each installed settings catalog.
use super::{
    native_clock,
    subject::{DatabaseAuthority, Identity},
};
use crate::{
    SourceReadMetrics,
    activity::ActivityApproval,
    conn::Pool,
    probe::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE},
    read::{NativeRead, ReadSession, invalid_data, source_failure},
    settings::{Kind, read, read_current},
};
use culprit_model::{Error, ErrorCode, Result, StateSourceCoverage};
use culprit_mssql_knowledge::{
    activity::profile::supports_builtin_census,
    catalog::settings::{LocalSettingsVersion, SettingRow, SettingsFrame, bounded_budget},
    database_identity::GovernanceProjection,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type SettingsCapture = Box<dyn NativeFrozenCapture<Frame = SettingsFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityApproval>,
) -> Result<SettingsCapture> {
    let budget = bounded_budget(requested);
    if profile.is_some() && budget != *requested {
        return Err(unsupported());
    }
    let mut io = ReadSession::collection(pool, budget.clone())?;
    if let Some(approval) = &profile {
        io = io.with_profile(approval.guard().clone());
    }
    Ok(from_reader(io, host, port, &budget, profile))
}

pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    host: String,
    port: u16,
    budget: &CollectionBudget,
    profile: Option<ActivityApproval>,
) -> SettingsCapture {
    Box::new(SettingsReader {
        io,
        host,
        port,
        max_rows: bounded_budget(budget).max_snapshot_rows as usize,
        profile,
        observed: None,
    })
}
struct ObservedSettings {
    owner: Identity,
    context: NativeReadContext,
}
struct SettingsReader<R> {
    io: R,
    host: String,
    port: u16,
    max_rows: usize,
    profile: Option<ActivityApproval>,
    observed: Option<ObservedSettings>,
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

impl<R: NativeRead> SettingsReader<R> {
    fn check_transport(&self, owner: &Identity) -> Result<()> {
        let generation = self.io.connection_generation();
        if let Some(approval) = &self.profile {
            approval.guard().check_connection(generation)?;
        }
        if let Identity::LocalDatabase(original) = owner {
            original.check_transport(generation)?;
        }
        Ok(())
    }
    fn settled<T>(&self, owner: &Identity, original: Result<T>) -> Result<T> {
        // Retirement cannot turn a native denial into a recoverable family gap or replace its error.
        if let Err(changed) = self.check_transport(owner) {
            return Err(original.err().unwrap_or(changed));
        }
        original
    }
    async fn clock(&mut self, owner: &Identity) -> Result<String> {
        self.check_transport(owner)?;
        let result = native_clock::clock(&mut self.io).await;
        self.settled(owner, result).map(|(at, _)| at)
    }
    fn admit_owner(&self, owner: &Identity) -> Result<()> {
        let (edition, major) = match owner {
            Identity::LocalDatabase(local) => (local.activity.edition, local.activity.major),
            Identity::Database { .. } => (ENGINE_EDITION_AZURE_SQL_DATABASE, 12),
            _ => return Err(unsupported()),
        };
        if matches!(self.profile, Some(ActivityApproval::Builtin(_))) && !supports_builtin_census(edition, major) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Identity::LocalDatabase(local) = owner
            && !(local.is_qualified()
                && local.activity.writable == Some(true)
                && (edition == ENGINE_EDITION_MANAGED_INSTANCE || matches!(edition, 2..=4) && major >= 13))
        {
            return Err(unsupported());
        }
        Ok(())
    }
    async fn family(
        &mut self,
        owner: &Identity,
        kind: Kind,
        rows: &mut Vec<SettingRow>,
    ) -> Result<StateSourceCoverage> {
        let source = kind.source().name.to_owned();
        if kind == Kind::Server && !matches!(owner, Identity::LocalDatabase(_)) {
            return Ok(StateSourceCoverage::not_applicable(source));
        }
        let remaining = self.max_rows.saturating_sub(rows.len());
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        self.check_transport(owner)?;
        owner.admit(&mut self.io).await?;
        self.check_transport(owner)?;
        let result = match owner {
            Identity::LocalDatabase(local) => read_current(&mut self.io, kind, remaining, local).await,
            _ => read(&mut self.io, kind, remaining).await,
        };
        if let Err(changed) = self.check_transport(owner) {
            return Err(result.err().unwrap_or(changed));
        }
        let batch = match result {
            Ok(batch) => batch,
            Err(error) => return source_failure(source, error),
        };
        let count = u32::try_from(batch.len()).map_err(|_| invalid_data())?;
        rows.extend(batch);
        Ok(StateSourceCoverage::collected(source, count))
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for SettingsReader<R> {
    type Frame = SettingsFrame;
    type Work = SourceReadMetrics;
    fn check_lifetime(&self) -> Result<()> {
        if let Some(approval) = &self.profile {
            approval.guard().check_connection(self.io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe(&mut self) -> Result<SettingsFrame> {
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
        }
        let owner = DatabaseAuthority::LocalDatabase
            .read(&mut self.io, &self.host, self.port, GovernanceProjection::Identity)
            .await?
            .identity;
        self.admit_owner(&owner)?;
        let local = match &owner {
            Identity::LocalDatabase(local) => Some(local),
            _ => None,
        };
        if let (Some(approval), Some(local)) = (&self.profile, local) {
            approval.guard().bind_native(&local.completed(local)?, self.io.connection_generation())?;
        }
        let from = self.clock(&owner).await?;
        let mut context = NativeReadContext {
            target: owner.target(),
            partition: owner.partition()?,
            observed_from: from.clone(),
            observed_until: from.clone(),
            database_writable: Some(true),
        };
        if let Some(approval) = &self.profile
            && local.is_none()
        {
            approval.guard().bind_native(&context, self.io.connection_generation())?;
        }
        let version = local.filter(|_| self.profile.is_some()).map(|local| LocalSettingsVersion {
            managed_instance: local.activity.edition == ENGINE_EDITION_MANAGED_INSTANCE,
            major: local.activity.major,
        });
        let mut values = Vec::new();
        let mut coverage = Vec::new();
        for kind in Kind::ALL {
            coverage.push(self.family(&owner, kind, &mut values).await?);
        }
        context.observed_until = self.clock(&owner).await?;
        if !owner.accepts_observation_bounds(&from, &context.observed_until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.observed = Some(ObservedSettings { owner, context: context.clone() });
        Ok(SettingsFrame { context, version, coverage, values })
    }

    async fn verify(&mut self) -> Result<bool> {
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        self.check_transport(&original.owner)?;
        let after = original.owner.recheck(&mut self.io, &self.host, self.port).await?;
        if !original.owner.confirmed_by(&after, &original.context.observed_until) {
            return Ok(false);
        }
        if let Some(approval) = &self.profile {
            let context = match (&original.owner, &after) {
                (Identity::LocalDatabase(before), Identity::LocalDatabase(after)) => before.completed(after)?,
                _ => original.context.clone(),
            };
            approval.guard().verify_final(&context, self.io.connection_generation())?;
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
