//! The waits of a database, of a server and of an elastic pool, each with its own proof.
use crate::activity::WaitSample;
use crate::activity::profile::ActivityBinding;
use crate::database_identity::{GovernanceProjection, profile};
use crate::resources::counter_capture::{CounterFrame, WaitCounterRequest};
use crate::resources::pool::{MssqlPoolCurrentAuthority, MssqlPoolScopeQualification};
use crate::rights;
use crate::row::invalid_data;
use crate::session::{FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, source_failure};
use crate::subject;
use crate::subject::observation::HeldSubject;
use crate::subject::{DatabaseAuthority, Identity};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result, SharedResourceKind, StateSourceCoverage};
use culprit_protocol::{CollectionStop, CollectionSubject, NativeReadContext};
struct Original {
    owner: Identity,
    context: NativeReadContext,
    instance_generation: Option<u64>,
}
pub struct Capture {
    subject: CollectionSubject,
    max_rows: usize,
    host: String,
    port: u16,
    profile: Option<ActivityBinding>,
    observed: Option<Original>,
}
impl FrozenRequest for WaitCounterRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, approval }: Opening) -> Result<Capture> {
        subject::is_shared(&subject)?;
        let max_rows = budget.max_snapshot_rows as usize;
        Ok(Capture { subject, max_rows, host, port, profile: approval, observed: None })
    }
}

impl Capture {
    async fn owner(&self, io: &mut impl SqlServerSession) -> Result<Identity> {
        if matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind == SharedResourceKind::Pool)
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
    async fn family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &Identity,
        held: &HeldSubject<'_>,
    ) -> Result<(StateSourceCoverage, Vec<WaitSample>)> {
        use crate::activity::reads::waits::{self, Scope};
        let source = crate::sources::WAITS.name.to_owned();
        if let Identity::PoolCurrent(pool) = owner {
            let code = match pool.point.scope_qualification() {
                MssqlPoolScopeQualification::Qualified => None,
                MssqlPoolScopeQualification::UnqualifiedTier => Some(ErrorCode::Unsupported),
                MssqlPoolScopeQualification::VisibilityUnavailable => Some(ErrorCode::PermissionDenied),
            };
            if let Some(code) = code {
                let error = Error::new(code, culprit_model::t!("collection.unsupported"));
                return Ok((source_failure(source, error, rights::POOL_STATE)?, Vec::new()));
            }
        }
        if self.max_rows == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        held.admit(io).await?;
        let limit = self.max_rows.min(MAX_BUFFERED_FAMILY_ROWS);
        let (scope, rights) = match owner {
            Identity::PoolCurrent(_) => (Scope::ElasticPool, rights::POOL_STATE),
            Identity::Instance(_) => (Scope::Server, rights::INSTANCE_STATE),
            _ => (Scope::Database, rights::AZURE_STATE),
        };
        let result = waits::read(io, scope, limit).await.map_err(crate::session::ReadError::into_error);
        held.confirm_after(io, &result)?;
        match result {
            Ok(rows) => {
                let count = rows.len();
                if count > self.max_rows {
                    return Err(CollectionStop::RowLimit.error());
                }
                Ok((StateSourceCoverage::collected(source, crate::row::narrow(count)?), rows))
            }
            Err(error) => Ok((source_failure(source, error, rights)?, Vec::new())),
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
        if let Some(profile) = &self.profile {
            let (edition, major) = owner.release();
            profile.check_release(edition, major)?;
        }
        let instance_generation = if matches!(owner, Identity::Instance(_)) {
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
