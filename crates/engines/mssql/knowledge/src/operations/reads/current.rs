//! Project one frozen operational frame from a confirmed native subject.
mod local;
pub mod pool;

use super::point;
use crate::activity::profile::{ActivityBinding, supports_builtin_census};
use crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use crate::database_identity::GovernanceProjection;
use crate::operations::current::{OperationalBatch, OperationalFrame, OperationalPopulation};
use crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;
use crate::row::invalid_data;
use crate::session::{
    FrozenDeclaration, MAX_BUFFERED_FAMILY_ROWS, SqlServerSession, clock as native_clock, source_failure,
};
use crate::subject;
use culprit_model::time::canonical_time;
use culprit_model::{ErrorCode, Result, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext};
struct Observed {
    owner: subject::Identity,
    until: String,
    profile_from: Option<String>,
}
pub struct Capture {
    subject: CollectionSubject,
    budget: CollectionBudget,
    host: String,
    port: u16,
    profile: Option<ActivityBinding>,
    observed: Option<Observed>,
}
impl Capture {
    pub fn new(
        subject: CollectionSubject,
        budget: CollectionBudget,
        host: String,
        port: u16,
        profile: Option<ActivityBinding>,
    ) -> Self {
        Self { subject, budget, host, port, profile, observed: None }
    }
    #[cfg(feature = "native-test-support")]
    pub async fn read_one_family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &subject::Identity,
        family: point::Family,
        visible: bool,
    ) -> Result<(StateSourceCoverage, Vec<OperationalBatch>)> {
        let mut rows = Populations::new(self.budget.max_snapshot_rows);
        let coverage = self.family(io, owner, family, visible, &mut rows).await?;
        Ok((coverage, rows.batches))
    }
    fn check_transport(&self, io: &impl SqlServerSession, owner: &subject::Identity) -> Result<()> {
        self.check_lifetime(io)?;
        if let subject::Identity::LocalDatabase(owner) = owner {
            owner.check_transport(io.connection_generation())?;
        }
        Ok(())
    }
    fn admit_profile(&self, owner: &subject::Identity) -> Result<()> {
        if !matches!(self.profile, Some(ActivityBinding::Builtin(_))) {
            return Ok(());
        }
        let (edition, major) = match owner {
            subject::Identity::LocalDatabase(owner) => (owner.activity.edition, owner.activity.major),
            subject::Identity::Instance(owner) => (owner.engine_edition(), owner.major),
            subject::Identity::Database { .. } | subject::Identity::PoolNative(_) => {
                (crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE, 12)
            }
            _ => return Err(CollectionStop::SourceChanged.error()),
        };
        supports_builtin_census(edition, major).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error())
    }
    fn bind_profile(
        &self,
        io: &impl SqlServerSession,
        owner: &subject::Identity,
        from: &str,
        until: &str,
    ) -> Result<Option<String>> {
        let Some(profile) = &self.profile else { return Ok(None) };
        let context = owner.read_context(from, until)?;
        profile.guard().bind_native(&context, io.connection_generation())?;
        Ok(Some(context.observed_from))
    }
    async fn clock(&self, io: &mut impl SqlServerSession, owner: &subject::Identity) -> Result<(String, bool)> {
        self.check_transport(io, owner)?;
        let result = native_clock(io).await;
        if let Err(changed) = self.check_transport(io, owner) {
            return Err(result.err().unwrap_or(changed));
        }
        result
    }
    async fn family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &subject::Identity,
        family: point::Family,
        visible: bool,
        rows: &mut Populations,
    ) -> Result<StateSourceCoverage> {
        let source = family.source().name.to_owned();
        let local = matches!(owner, subject::Identity::LocalDatabase(_));
        if local && !family.allowed_locally() {
            return Ok(StateSourceCoverage::unavailable(source, ErrorCode::Unsupported, None));
        }
        match family.availability(visible) {
            point::Availability::NotApplicable => return Ok(StateSourceCoverage::not_applicable(source)),
            point::Availability::MissingMetadata => {
                return Ok(StateSourceCoverage::unavailable(source, ErrorCode::PermissionDenied, None));
            }
            point::Availability::Available => {}
        }
        let remaining = rows.remaining()?;
        self.check_transport(io, owner)?;
        owner.admit(io).await?;
        self.check_transport(io, owner)?;
        let result = family.read(io, remaining.min(MAX_BUFFERED_FAMILY_ROWS), Some(owner)).await;
        if let Err(changed) = self.check_transport(io, owner) {
            return Err(result.err().unwrap_or(changed));
        }
        if local {
            local::validate(owner, family, &result)?;
        }
        rows.record(family, result)
    }
    async fn opening(
        &self,
        io: &mut impl SqlServerSession,
        owner: &subject::Identity,
        rows: &mut Populations,
    ) -> Result<(String, bool, Option<StateSourceCoverage>)> {
        if let subject::Identity::Database { database, .. } = owner {
            let read = crate::catalog::reads::database_properties::read(io).await?;
            if database.database != read.database {
                return Err(CollectionStop::SourceChanged.error());
            }
            let coverage = match read.properties {
                Ok(point) => {
                    rows.remaining()?;
                    point.key()?;
                    rows.push(OperationalBatch::new(
                        DATABASE_PROPERTIES_SOURCE,
                        OperationalPopulation::DatabaseProperties(Box::new(point)),
                        true,
                    ))?
                }
                Err(error) => source_failure(DATABASE_PROPERTIES_SOURCE.into(), error)?,
            };
            return Ok((canonical_time(&read.observed_at)?, read.metadata_visible, Some(coverage)));
        }
        let (at, visible) = self.clock(io, owner).await?;
        let missing = matches!(owner, subject::Identity::LocalDatabase(_))
            .then(|| StateSourceCoverage::unavailable(DATABASE_PROPERTIES_SOURCE.into(), ErrorCode::Unsupported, None));
        Ok((at, visible, missing))
    }
    async fn capture_pool(
        &mut self,
        io: &mut impl SqlServerSession,
        resource: &culprit_model::SharedResourceIdentity,
    ) -> Result<OperationalFrame> {
        let capture = pool::read(io, resource, &self.budget).await?;
        let owner = subject::Identity::PoolNative(Box::new(capture.owner));
        self.admit_profile(&owner)?;
        let context = &capture.frame.context;
        let profile_from = self.bind_profile(io, &owner, &context.observed_from, &context.observed_until)?;
        self.observed = Some(Observed { owner, until: context.observed_until.clone(), profile_from });
        Ok(capture.frame)
    }
}

struct Populations {
    batches: Vec<OperationalBatch>,
    remaining: usize,
}
impl Populations {
    fn new(limit: u32) -> Self {
        Self { batches: vec![], remaining: limit as usize }
    }
    fn remaining(&self) -> Result<usize> {
        if self.remaining == 0 { Err(CollectionStop::RowLimit.error()) } else { Ok(self.remaining) }
    }
    fn record(
        &mut self,
        family: point::Family,
        result: Result<Option<OperationalBatch>>,
    ) -> Result<StateSourceCoverage> {
        let source = family.source().name.to_owned();
        match result {
            Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
            Ok(Some(batch)) => match batch.validate() {
                Ok(()) => self.push(batch),
                Err(error) => source_failure(source, error),
            },
            Err(error) => source_failure(source, error),
        }
    }
    fn push(&mut self, batch: OperationalBatch) -> Result<StateSourceCoverage> {
        let count = batch.population.record_count();
        self.remaining = self.remaining.checked_sub(count).ok_or_else(|| CollectionStop::RowLimit.error())?;
        let mut coverage = StateSourceCoverage::observed(
            batch.source.into(),
            count.try_into().map_err(|_| invalid_data())?,
            batch.complete_scope,
        );
        coverage.error_code = batch.error_code;
        self.batches.push(batch);
        Ok(coverage)
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = OperationalFrame;
    fn check_lifetime<S: SqlServerSession>(&self, io: &S) -> Result<()> {
        if let Some(profile) = &self.profile {
            profile.guard().check_connection(io.connection_generation())?;
        }
        Ok(())
    }
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<OperationalFrame> {
        self.observed = None;
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        if let CollectionSubject::Shared { resource } = &self.subject
            && pool::is_pool(&self.subject)
        {
            let resource = resource.clone();
            return self.capture_pool(io, &resource).await;
        }
        let shared = subject::is_shared(&self.subject)?;
        let (families, detail, authority) = if shared {
            (point::shared_families(), GovernanceProjection::Identity, subject::DatabaseAuthority::AzureOnly)
        } else {
            (point::families(), GovernanceProjection::ConfiguredLogRates, subject::DatabaseAuthority::LocalFiles)
        };
        let read = subject::read_detail(io, &self.subject, &self.host, self.port, detail, authority).await?;
        let owner = read.identity;
        self.admit_profile(&owner)?;
        let mut rows = Populations::new(self.budget.max_snapshot_rows);
        let (mut from, visible, properties) = self.opening(io, &owner, &mut rows).await?;
        let profile_from = self.bind_profile(io, &owner, &from, &from)?;
        let mut sources = Vec::new();
        for family in &families {
            sources.push(self.family(io, &owner, *family, visible, &mut rows).await?);
        }
        if detail == GovernanceProjection::ConfiguredLogRates {
            sources.push(match read.configured_log_rates {
                Ok(Some(point)) => {
                    if let Some(at) = &point.observed_at
                        && canonical_time(at)? < from
                    {
                        from = at.clone();
                    }
                    let batch = OperationalBatch::new(
                        CONFIGURED_LOG_RATES_SOURCE,
                        OperationalPopulation::ConfiguredLogRates(Box::new(point)),
                        false,
                    );
                    rows.remaining()?;
                    batch.validate()?;
                    rows.push(batch)?
                }
                Ok(None) => {
                    StateSourceCoverage::unavailable(CONFIGURED_LOG_RATES_SOURCE.into(), ErrorCode::Unsupported, None)
                }
                Err(error) => source_failure(CONFIGURED_LOG_RATES_SOURCE.into(), error)?,
            });
        }
        let (until, final_visible) = self.clock(io, &owner).await?;
        if !final_visible {
            for (outcome, family) in sources.iter_mut().zip(families) {
                if family.requires_metadata()
                    && matches!(
                        outcome.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Empty
                    )
                {
                    outcome.state = culprit_model::SourceState::Partial;
                    outcome.complete_scope = false;
                    outcome.error_code = Some(ErrorCode::PermissionDenied);
                }
            }
        }
        sources.extend(properties);
        if !owner.accepts_observation_bounds(&from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: owner.target(),
            partition: owner.partition()?,
            observed_from: from,
            observed_until: until.clone(),
            database_writable: match &owner {
                subject::Identity::LocalDatabase(local) => local.activity.writable,
                subject::Identity::Database { .. } => Some(true),
                _ => None,
            },
        };
        self.observed = Some(Observed { owner, until, profile_from });
        Ok(OperationalFrame { context, pool: None, batches: rows.batches, sources })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        self.check_transport(io, &original.owner)?;
        let after = original.owner.recheck(io, &self.host, self.port).await?;
        if !original.owner.confirmed_by(&after, &original.until) {
            return Ok(false);
        }
        if let Some(profile) = &self.profile {
            let context = match (&original.owner, &after) {
                (subject::Identity::LocalDatabase(before), subject::Identity::LocalDatabase(after)) => {
                    before.completed(after)?
                }
                _ => after.read_context(original.profile_from.as_deref().ok_or_else(invalid_data)?, &original.until)?,
            };
            profile.guard().verify_final(&context, io.connection_generation())?;
        }
        Ok(true)
    }
}
