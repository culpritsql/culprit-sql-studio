//! Waits and memory failures retain their native authority and independent coverage.
use crate::activity::profile::ActivityBinding;
use crate::database_identity::{GovernanceProjection, profile};
use crate::resources::counter_capture::{CounterFrame, CounterRead, CounterRows};
use crate::resources::pool::{MssqlPoolCurrentAuthority, MssqlPoolScopeQualification};
use crate::rights;
use crate::row::invalid_data;
use crate::session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, source_failure};
use crate::subject;
use crate::subject::observation::HeldSubject;
use crate::subject::{DatabaseAuthority, Identity};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, StateSourceCoverage, error::DeclaredRight,
};
use culprit_protocol::{CollectionStop, CollectionSubject, NativeReadContext};
struct Original {
    owner: Identity,
    context: NativeReadContext,
    instance_generation: Option<u64>,
}
pub struct Capture {
    point: CounterRead,
    subject: CollectionSubject,
    max_rows: usize,
    host: String,
    port: u16,
    profile: Option<ActivityBinding>,
    observed: Option<Original>,
}
impl FrozenRequest for CounterRead {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, approval }: Opening) -> Result<Capture> {
        if !subject::is_shared(&subject)? && self == CounterRead::MemoryFailures {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let max_rows = budget.max_snapshot_rows as usize;
        Ok(Capture { point: self, subject, max_rows, host, port, profile: approval, observed: None })
    }
}

impl Capture {
    async fn owner(&self, io: &mut impl SqlServerSession) -> Result<Identity> {
        if self.point == CounterRead::Waits
            && matches!(&self.subject,CollectionSubject::Shared{resource} if resource.kind==SharedResourceKind::Pool)
        {
            profile::ensure_supported(io).await?;
            let context = crate::resources::reads::history::pool::CurrentContext::read(io).await?;
            let owner = Identity::PoolCurrent(Box::new(context));
            if !self.subject.accepts(&owner.target()) {
                return Err(CollectionStop::SourceChanged.error());
            }
            return Ok(owner);
        }
        Ok(subject::read_detail(
            io,
            &self.subject,
            &self.host,
            self.port,
            GovernanceProjection::Identity,
            DatabaseAuthority::AzureOnly,
        )
        .await?
        .identity)
    }
    /// What a login needs for this one source of this owner.
    fn rights(&self, owner: &Identity) -> &'static [DeclaredRight] {
        match (self.point, owner) {
            (CounterRead::MemoryFailures, _) => rights::MEMORY_FAILURES,
            (CounterRead::Waits, Identity::PoolCurrent(_)) => rights::POOL_STATE,
            (CounterRead::Waits, Identity::Instance(_)) => rights::INSTANCE_STATE,
            (CounterRead::Waits, _) => rights::AZURE_STATE,
        }
    }
    async fn family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
        held: &HeldSubject<'_>,
    ) -> Result<(StateSourceCoverage, Option<CounterRows>)> {
        let source = match self.point {
            CounterRead::Waits => crate::sources::WAITS.name,
            CounterRead::MemoryFailures => crate::sources::MEMORY_FAILURES.name,
        }
        .to_owned();
        if let Identity::PoolCurrent(pool) = owner {
            let code = match pool.point.scope_qualification() {
                MssqlPoolScopeQualification::Qualified => None,
                MssqlPoolScopeQualification::UnqualifiedTier => Some(ErrorCode::Unsupported),
                MssqlPoolScopeQualification::VisibilityUnavailable => Some(ErrorCode::PermissionDenied),
            };
            if let Some(code) = code {
                let error = Error::new(code, culprit_model::t!("collection.unsupported"));
                return Ok((source_failure(source, error, rights::POOL_STATE)?, None));
            }
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        held.admit(io).await?;
        let limit = self.max_rows.min(MAX_BUFFERED_FAMILY_ROWS);
        let result = match self.point {
            CounterRead::MemoryFailures => match owner {
                // Only Azure SQL Database has elastic pools, so the edition is known.
                Identity::PoolServed(_) => crate::memory_failures::reads::events(io, limit).await.map(Some),
                _ => crate::memory_failures::reads::read(io, limit).await,
            }
            .map(|rows| rows.map(CounterRows::MemoryFailures)),
            CounterRead::Waits => {
                let scope = match owner {
                    Identity::PoolCurrent(_) => crate::activity::reads::waits::Scope::ElasticPool,
                    Identity::Instance(_) => crate::activity::reads::waits::Scope::Server,
                    _ => crate::activity::reads::waits::Scope::Database,
                };
                crate::activity::reads::waits::read(io, scope, limit)
                    .await
                    .map_err(crate::session::ReadError::into_error)
                    .map(|rows| Some(CounterRows::Waits(rows)))
            }
        };
        held.confirm_after(io, &result)?;
        match result {
            Ok(Some(rows)) => {
                let count = rows.count();
                if count > self.max_rows {
                    return Err(CollectionStop::RowLimit.error());
                }
                Ok((StateSourceCoverage::collected(source, crate::row::narrow(count)?), Some(rows)))
            }
            Ok(None) => Ok((StateSourceCoverage::not_applicable(source), None)),
            Err(error) => Ok((source_failure(source, error, self.rights(owner))?, None)),
        }
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = CounterFrame;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|approval| approval.guard().as_ref())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CounterFrame> {
        self.observed = None;
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let owner = self.owner(io).await?;
        let (edition, major) = match &owner {
            Identity::Instance(owner) => (owner.engine_edition(), owner.major),
            _ => (crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE, 12),
        };
        if let Some(profile) = &self.profile {
            profile.check_release(edition, major)?;
        }
        let instance_generation = if self.point == CounterRead::Waits && matches!(owner, Identity::Instance(_)) {
            Some(
                io.connection_generation()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
            )
        } else {
            None
        };
        let held = HeldSubject::new(&owner, self.profile.as_ref()).with_instance_generation(instance_generation);
        let (from, _) = held.clock(io).await?;
        if let Some(profile) = &self.profile {
            profile.guard().bind_native(&owner.read_context(&from, &from)?, io.connection_generation())?;
        }
        let (coverage, rows) = self.family(io, &owner, &held).await?;
        held.check(io)?;
        let (until, pool) = if let Identity::PoolCurrent(before) = &owner {
            let after = before.recheck(io).await?;
            if !before.confirms(&after, &from) {
                return Err(CollectionStop::SourceChanged.error());
            }
            (
                after.point.observed_at.clone(),
                Some(MssqlPoolCurrentAuthority { before: before.point.clone(), after: after.point, native: None }),
            )
        } else {
            (held.clock(io).await?.0, None)
        };
        held.check(io)?;
        if !owner.accepts_observation_bounds(&from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = owner.read_context(&from, &until)?;
        self.observed = Some(Original { owner, context: context.clone(), instance_generation });
        Ok(CounterFrame { context, pool, coverage, rows })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        HeldSubject::new(&original.owner, self.profile.as_ref())
            .with_instance_generation(original.instance_generation)
            .check(io)?;
        let (after, final_at) = if original.instance_generation.is_some() {
            original.owner.recheck_clock(io, &self.host, self.port).await?
        } else {
            (original.owner.recheck(io, &self.host, self.port).await?, None)
        };
        let until = &original.context.observed_until;
        let confirmed = original.owner.confirmed_by(&after, until)
            && original.instance_generation.is_none_or(|generation| {
                io.connection_generation() == Some(generation)
                    && final_at.as_deref().is_some_and(|at| ObservationBounds::new(until, at).is_some())
            });
        if confirmed && let Some(profile) = &self.profile {
            let final_context =
                after.read_context(&original.context.observed_from, final_at.as_deref().unwrap_or(until))?;
            profile.guard().verify_final(&final_context, io.connection_generation())?;
        }
        Ok(confirmed)
    }
}
