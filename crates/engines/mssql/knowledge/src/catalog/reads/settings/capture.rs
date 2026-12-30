//! Observe settings on the selected database and retain per-family coverage.
use super::{FamilyRead, Kind, read_family, settle_for_replica};
use crate::{
    activity::profile::ActivityBinding,
    catalog::settings::{LocalSettingsVersion, MssqlSettingsFormat, SettingRow, SettingsFrame},
    database_identity::GovernanceProjection,
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE},
    row::invalid_data,
    session::{FrozenRequest, Opening, SqlServerSession, source_failure},
    subject::{DatabaseAuthority, Identity, observation::HeldSubject},
};
use culprit_model::{Error, ErrorCode, Result, StateSourceCoverage};
use culprit_protocol::{CollectionStop, NativeReadContext};

/// Every Azure SQL database reports this version, whichever engine runs under it.
const AZURE_SQL_DATABASE_MAJOR: u32 = 12;

struct ObservedSettings {
    owner: Identity,
    context: NativeReadContext,
}
pub struct Capture {
    host: String,
    port: u16,
    max_rows: usize,
    profile: Option<ActivityBinding>,
    observed: Option<ObservedSettings>,
}

/// The settings of the server and of the selected database.
#[derive(Clone, Copy)]
pub struct SettingsRequest;

impl FrozenRequest for SettingsRequest {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, approval, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, max_rows: budget.max_snapshot_rows as usize, profile: approval, observed: None })
    }
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

impl Capture {
    fn admit_owner(&self, owner: &Identity) -> Result<()> {
        let (edition, major) = match owner {
            Identity::LocalDatabase(local) => (local.activity.edition, local.activity.major),
            Identity::Database(_) => (ENGINE_EDITION_AZURE_SQL_DATABASE, AZURE_SQL_DATABASE_MAJOR),
            _ => return Err(unsupported()),
        };
        if let Some(profile) = &self.profile {
            profile.check_release(edition, major)?;
        }
        if let Identity::LocalDatabase(local) = owner
            && !(local.is_qualified()
                && (edition == ENGINE_EDITION_MANAGED_INSTANCE
                    || crate::platform::BOXED_EDITIONS.contains(&edition) && major >= 13))
        {
            return Err(unsupported());
        }
        Ok(())
    }
    async fn family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
        kind: Kind,
        rows: &mut Vec<SettingRow>,
        of_replica: &mut bool,
    ) -> Result<StateSourceCoverage> {
        let source = kind.source().name.to_owned();
        if kind == Kind::Server && !matches!(owner, Identity::LocalDatabase(_)) {
            return Ok(StateSourceCoverage::not_applicable(source));
        }
        let remaining = self.max_rows.saturating_sub(rows.len());
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let held = HeldSubject::new(owner, self.profile.as_ref());
        held.admit(io).await?;
        let local = match owner {
            Identity::LocalDatabase(local) => Some(local.as_ref()),
            _ => None,
        };
        let result = read_family(io, kind, remaining, local).await;
        held.confirm_after(io, &result)?;
        let FamilyRead { values: batch, properties } = match result {
            Ok(read) => read,
            Err(error) => return source_failure(source, error, crate::rights::STATE.named),
        };
        let count = crate::row::narrow::<u32>(batch.len())?;
        *of_replica |= properties.is_some_and(|point| point.is_readable_replica());
        rows.extend(batch);
        Ok(StateSourceCoverage::collected(source, count))
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = SettingsFrame;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|approval| approval.guard().as_ref())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<SettingsFrame> {
        self.observed = None;
        if let Some(approval) = &self.profile {
            approval.guard().ensure_active()?;
        }
        let owner = DatabaseAuthority::LocalDatabase
            .read(io, &self.host, self.port, GovernanceProjection::Identity)
            .await?
            .identity;
        self.admit_owner(&owner)?;
        let local = match &owner {
            Identity::LocalDatabase(local) => Some(local),
            _ => None,
        };
        if let (Some(approval), Some(local)) = (&self.profile, local) {
            approval.guard().bind_native(&local.completed(local)?, io.connection_generation())?;
        }
        let held = HeldSubject::new(&owner, self.profile.as_ref());
        let (from, _) = held.clock(io).await?;
        let mut context = NativeReadContext {
            target: owner.target(),
            partition: owner.partition()?,
            observed_from: from.clone(),
            observed_until: from.clone(),
            database_writable: owner.database_writable(),
        };
        if let Some(approval) = &self.profile
            && local.is_none()
        {
            approval.guard().bind_server(&context, owner.unplaced().as_ref(), io.connection_generation())?;
        }
        let version = match local {
            Some(local) => self.profile.as_ref().map(|_| LocalSettingsVersion {
                format: match local.activity.edition {
                    ENGINE_EDITION_MANAGED_INSTANCE => MssqlSettingsFormat::ManagedInstance,
                    _ => MssqlSettingsFormat::Server,
                },
                major: local.activity.major,
            }),
            // `admit_owner` let only Azure SQL Database through here, and that names its own product.
            None => Some(LocalSettingsVersion {
                format: MssqlSettingsFormat::AzureSqlDatabase,
                major: AZURE_SQL_DATABASE_MAJOR,
            }),
        };
        let mut values = Vec::new();
        let mut coverage = Vec::new();
        let mut of_replica = false;
        for kind in Kind::ALL {
            coverage.push(self.family(io, &owner, kind, &mut values, &mut of_replica).await?);
        }
        if of_replica {
            settle_for_replica(&mut values);
        }
        context.observed_until = held.clock(io).await?.0;
        if !owner.accepts_observation_bounds(&from, &context.observed_until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.observed = Some(ObservedSettings { owner, context: context.clone() });
        Ok(SettingsFrame { context, version, coverage, values })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        HeldSubject::new(&original.owner, self.profile.as_ref()).check(io)?;
        let after = original.owner.recheck(io, &self.host, self.port).await?;
        if !original.owner.confirmed_by(&after, &original.context.observed_until) {
            return Ok(false);
        }
        if let Some(approval) = &self.profile {
            let context = match (&original.owner, &after) {
                (Identity::LocalDatabase(before), Identity::LocalDatabase(after)) => before.completed(after)?,
                _ => original.context.clone(),
            };
            approval.guard().verify_server(&context, after.unplaced().as_ref(), io.connection_generation())?;
        }
        Ok(true)
    }
}
