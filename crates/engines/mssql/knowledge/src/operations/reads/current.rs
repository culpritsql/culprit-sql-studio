//! Project one frozen operational frame from a confirmed native subject.
#[cfg(any(test, feature = "native-test-support"))]
mod fixture;
mod local;
pub mod pool;
pub mod reads;
#[cfg(test)]
mod tests;

use super::{cleanup, point};
use crate::activity::profile::ActivityBinding;
use crate::capture_room::leaves_time;
use crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;
use crate::database_identity::GovernanceProjection;
use crate::operations::current::{OperationalBatch, OperationalFrame, OperationalPopulation};
use crate::reads::DeclaredRecipe;
use crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;
use crate::resources::reads::history::pool::process_shared_by;
use crate::rights;
use crate::row::invalid_data;
use crate::session::{
    FrozenDeclaration, FrozenRequest, MAX_BUFFERED_FAMILY_ROWS, Opening, SqlServerSession, missing_reason,
    source_failure,
};
use crate::subject::{self, observation::HeldSubject};
use culprit_model::coverage::{SourcePart, WhyPartial};
use culprit_model::time::canonical_time;
use culprit_model::{
    ErrorCode, NativeActivityIdentity, Result, SourceFailure, StateSourceCoverage, UtcInstant, error::DeclaredRight,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext, SourcePartition, slow_source,
};
use std::time::{Duration, Instant};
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
/// The operational state of whatever the caller selected: a database, an instance or an elastic pool.
#[derive(Clone, Copy)]
pub struct OperationalRequest;

impl FrozenRequest for OperationalRequest {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, host, port, approval, .. }: Opening) -> Result<Capture> {
        subject::is_shared(&subject)?;
        Ok(Capture { subject, budget, host, port, profile: approval, observed: None })
    }
}

impl Capture {
    #[cfg(any(test, feature = "native-test-support"))]
    pub async fn read_one_family(
        &self,
        io: &mut impl SqlServerSession,
        owner: &subject::Identity,
        family: point::Family,
        visible: bool,
    ) -> Result<(StateSourceCoverage, Vec<OperationalBatch>)> {
        let mut rows = self.populations()?;
        let coverage = self.family(io, owner, family, visible, &mut rows).await?;
        Ok((coverage, rows.batches))
    }
    fn populations(&self) -> Result<Populations> {
        let of_server = subject::is_shared(&self.subject)?.then_some(reads::InstanceOperational::RECIPE.rights.named);
        Ok(Populations::new(&self.budget, of_server))
    }
    fn admit_profile(&self, owner: &subject::Identity) -> Result<()> {
        let Some(profile @ ActivityBinding::Builtin(_)) = &self.profile else {
            return Ok(());
        };
        let (edition, major) = match owner {
            subject::Identity::LocalDatabase(_)
            | subject::Identity::DatabaseOnServer(_)
            | subject::Identity::Instance(_)
            | subject::Identity::PoolNative(_) => owner.release(),
            _ => return Err(CollectionStop::SourceChanged.error()),
        };
        profile.check_release(edition, major)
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
        profile.guard().bind_server(&context, owner.unplaced().as_ref(), io.connection_generation())?;
        Ok(Some(context.observed_from))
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
                return Ok(StateSourceCoverage::unavailable(
                    source,
                    SourceFailure::missing(rights::DEFINITION.named),
                    None,
                ));
            }
            point::Availability::Available => {}
        }
        let room = match rows.room(family) {
            Ok(room) => room,
            Err(unread) => return Ok(*unread),
        };
        let held = HeldSubject::new(owner, self.profile.as_ref());
        let connection = io.connection_generation();
        let result = match held.admit(io).await {
            Ok(()) => family.read(io, room, Some(owner)).await,
            Err(error) => Err(error),
        };
        held.confirm_after(io, &result)?;
        if local {
            local::validate(owner, family, &result)?;
        }
        rows.record(family, result, io.still_holds(connection))
    }
    async fn opening(
        &self,
        io: &mut impl SqlServerSession,
        owner: &subject::Identity,
        rows: &mut Populations,
    ) -> Result<(String, bool, Option<StateSourceCoverage>)> {
        if let subject::Identity::DatabaseOnServer(owner) = owner {
            let read = crate::catalog::reads::database_properties::read(io).await?;
            if owner.activity.database.database != read.database {
                return Err(CollectionStop::SourceChanged.error());
            }
            let coverage = match read.properties {
                Ok(point) => {
                    point.key()?;
                    rows.push(OperationalBatch::new(
                        DATABASE_PROPERTIES_SOURCE,
                        OperationalPopulation::DatabaseProperties(Box::new(point)),
                        None,
                    ))?
                }
                Err(error) => source_failure(DATABASE_PROPERTIES_SOURCE.into(), error, rights::OPEN.named)?,
            };
            return Ok((canonical_time(&read.observed_at)?, read.metadata_visible, Some(coverage)));
        }
        let (at, visible) = HeldSubject::new(owner, self.profile.as_ref()).clock(io).await?;
        let missing = matches!(owner, subject::Identity::LocalDatabase(_))
            .then(|| StateSourceCoverage::unavailable(DATABASE_PROPERTIES_SOURCE.into(), ErrorCode::Unsupported, None));
        Ok((at, visible, missing))
    }
    async fn capture_pool(
        &mut self,
        io: &mut impl SqlServerSession,
        resource: &culprit_model::SharedResourceIdentity,
    ) -> Result<OperationalFrame> {
        let before = pool::observe_owner(io, resource).await?;
        let at = &before.current.point.observed_at;
        let owner = subject::Identity::PoolNative(Box::new(before.clone()));
        self.admit_profile(&owner)?;
        let profile_from = self.bind_profile(io, &owner, at, at)?;
        let mut frame = pool::read(io, &before, &self.budget).await?;
        frame.sources = name_process(frame.sources, before.server_started_at(), false);
        self.observed = Some(Observed { owner, until: frame.context.observed_until.clone(), profile_from });
        Ok(frame)
    }
}

/// The queue of the workers is gone after a restart and after a failover, so the capture says when its process started and
/// whether it takes the writes. One source says it for all of them.
fn name_process(
    mut sources: Vec<StateSourceCoverage>,
    started_at: Option<UtcInstant>,
    only_writer: bool,
) -> Vec<StateSourceCoverage> {
    if let Some(first) = sources.first_mut() {
        *first = first.clone().with_server_start(started_at).from_only_writer(only_writer);
    }
    sources
}

struct Populations {
    batches: Vec<OperationalBatch>,
    remaining: usize,
    began: Instant,
    budget: CollectionBudget,
    /// The server stopped the statement of a source at its time limit.
    too_slow: bool,
    /// What a login needs for everything about a whole server. In one database each source has its own.
    rights: Option<&'static [DeclaredRight]>,
}
impl Populations {
    fn new(budget: &CollectionBudget, rights: Option<&'static [DeclaredRight]>) -> Self {
        let remaining = budget.max_snapshot_rows as usize;
        Self { batches: vec![], remaining, began: Instant::now(), budget: budget.clone(), too_slow: false, rights }
    }
    /// How many rows the source that comes next may bring. Without room for another row, or without time for another
    /// statement, it stays unread, and the sources before it keep their rows.
    ///
    /// The session goes on after one statement that ran out of time, but it ends with a second one. The question whether all
    /// of this comes from one server is still to come, and without its answer no row would count. So a server that was too
    /// slow once is only asked that.
    fn room(&self, family: point::Family) -> std::result::Result<usize, Box<StateSourceCoverage>> {
        self.has_room(family.source().name)?;
        Ok(family.share(self.remaining).min(MAX_BUFFERED_FAMILY_ROWS))
    }
    fn has_room(&self, source: &str) -> std::result::Result<(), Box<StateSourceCoverage>> {
        if !self.has_time() {
            return Err(slow_source::not_asked(source).into());
        }
        if self.remaining == 0 {
            let stop = CollectionStop::RowLimit;
            return Err(StateSourceCoverage::unavailable(source.into(), stop.error().code, Some(stop)).into());
        }
        Ok(())
    }
    /// Whether another statement still leaves the time and the session for the last question.
    fn has_time(&self) -> bool {
        let left = Duration::from_millis(self.budget.total_timeout_ms.into()).saturating_sub(self.began.elapsed());
        !self.too_slow && leaves_time(&self.budget, left)
    }
    /// `goes_on` says whether the session is still the one that the statements of this source were sent to.
    fn record(
        &mut self,
        family: point::Family,
        result: Result<Option<OperationalBatch>>,
        goes_on: bool,
    ) -> Result<StateSourceCoverage> {
        let source = family.source().name.to_owned();
        let rights = self.rights.unwrap_or(family.source().needs);
        match result {
            Ok(None) => Ok(StateSourceCoverage::not_applicable(source)),
            Ok(Some(batch)) => match batch.validate() {
                Ok(()) => self.push(batch),
                Err(error) => source_failure(source, error, rights),
            },
            Err(error) => {
                let limit = Duration::from_millis(self.budget.statement_timeout_ms.into());
                match slow_source::gap(&source, &missing_reason(error.clone()), limit, goes_on) {
                    Some(gap) => {
                        self.too_slow = true;
                        Ok(gap)
                    }
                    None => source_failure(source, error, rights),
                }
            }
        }
    }
    /// The sessions that have the oldest transactions open.
    fn sessions(&self) -> Vec<&NativeActivityIdentity> {
        let rows = self.batches.iter().filter_map(|batch| match &batch.population {
            OperationalPopulation::Cleanup(row) => Some(row.as_ref()),
            _ => None,
        });
        cleanup::sessions(rows)
    }
    fn push(&mut self, batch: OperationalBatch) -> Result<StateSourceCoverage> {
        let count = batch.population.record_count();
        self.remaining = self.remaining.checked_sub(count).ok_or_else(|| CollectionStop::RowLimit.error())?;
        let coverage =
            StateSourceCoverage::observed(batch.source.into(), crate::row::narrow(count)?, batch.failure.is_none())
                .with_unread_counts(batch.population.unread_counts().to_vec())
                .with_part(batch.part.clone())
                .with_failure(batch.failure.clone());
        self.batches.push(batch);
        Ok(coverage)
    }
}

#[async_trait::async_trait]
impl FrozenDeclaration for Capture {
    type Frame = OperationalFrame;
    fn binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.profile.as_ref().map(|approval| approval.guard().as_ref())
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
        let (families, detail) = if shared {
            (point::shared_families(), GovernanceProjection::Identity)
        } else {
            (point::families(), GovernanceProjection::ConfiguredLogRates)
        };
        let of_a_database = subject::DatabaseAuthority::OnItsServer;
        let read = subject::read_detail(io, &self.subject, &self.host, self.port, detail, of_a_database).await?;
        let owner = read.identity;
        self.admit_profile(&owner)?;
        let mut rows = self.populations()?;
        let (opened, visible, properties) = self.opening(io, &owner, &mut rows).await?;
        let profile_from = self.bind_profile(io, &owner, &opened, &opened)?;
        let mut from = opened.clone();
        let partition = owner.partition()?;
        let mut sources = Vec::new();
        for family in &families {
            sources.push(self.family(io, &owner, *family, visible, &mut rows).await?);
        }
        if detail == GovernanceProjection::ConfiguredLogRates {
            let room = rows.has_room(CONFIGURED_LOG_RATES_SOURCE);
            sources.push(match (read.configured_log_rates, room) {
                (Ok(Some(_)), Err(unread)) => *unread,
                (Ok(Some(point)), Ok(_)) => {
                    if let Some(at) = &point.observed_at
                        && UtcInstant::parse(at)? < UtcInstant::parse(&from)?
                    {
                        from = at.clone();
                    }
                    let batch = OperationalBatch::new(
                        CONFIGURED_LOG_RATES_SOURCE,
                        OperationalPopulation::ConfiguredLogRates(Box::new(point)),
                        (partition == SourcePartition::Target)
                            .then_some(SourcePart::Because(WhyPartial::UnknownServer)),
                    );
                    batch.validate()?;
                    rows.push(batch)?
                }
                (Ok(None), _) => {
                    StateSourceCoverage::unavailable(CONFIGURED_LOG_RATES_SOURCE.into(), ErrorCode::Unsupported, None)
                }
                (Err(error), _) => source_failure(CONFIGURED_LOG_RATES_SOURCE.into(), error, rights::STATE.named)?,
            });
        }
        let shared_with = match &owner {
            subject::Identity::DatabaseOnServer(server) if rows.has_time() => process_shared_by(io, server).await?,
            _ => None,
        };
        let (until, final_visible) = HeldSubject::new(&owner, self.profile.as_ref()).clock(io).await?;
        if !final_visible {
            for (outcome, family) in sources.iter_mut().zip(families) {
                if family.requires_metadata()
                    && matches!(
                        outcome.state,
                        culprit_model::SourceState::Collected | culprit_model::SourceState::Empty
                    )
                {
                    let hidden = Some(SourceFailure::missing(rights::DEFINITION.named));
                    *outcome = outcome.clone().with_failure(hidden);
                    outcome.state = culprit_model::SourceState::Partial;
                    outcome.complete_scope = false;
                }
            }
        }
        sources.extend(properties);
        let started_at = owner.server_started_at(&from);
        // The limits of the log come with the first question, before a copy says which one it is.
        if !owner.accepts_observation_bounds(&opened, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let hidden = match &owner {
            subject::Identity::DatabaseOnServer(server) => server.hides(server, &rows.sessions(), &partition)?,
            _ => owner.hides(),
        };
        let context = NativeReadContext {
            target: owner.target(),
            partition,
            observed_from: from,
            observed_until: until.clone(),
            database_writable: owner.database_writable(),
        };
        let only_writer =
            crate::replica::is_only_writer(&context.target, &context.partition, context.database_writable);
        let sources = name_process(sources, started_at, only_writer);
        let sources = sources.into_iter().map(|source| hidden.mark(source)).collect();
        self.observed = Some(Observed { owner, until, profile_from });
        Ok(OperationalFrame { context, pool: None, shared_with, batches: rows.batches, sources })
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        if let Some(profile) = &self.profile {
            profile.guard().ensure_active()?;
        }
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        HeldSubject::new(&original.owner, self.profile.as_ref()).check(io)?;
        let after = original.owner.recheck(io, &self.host, self.port).await?;
        if !original.owner.confirmed_by(&after, &original.until) {
            return Ok(false);
        }
        if let Some(profile) = &self.profile {
            let context = match (&original.owner, &after) {
                (subject::Identity::LocalDatabase(before), subject::Identity::LocalDatabase(after)) => {
                    before.completed(after)?
                }
                (subject::Identity::DatabaseOnServer(before), subject::Identity::DatabaseOnServer(after)) => {
                    before.sessions_read(&after.activity.at)?
                }
                _ => after.read_context(original.profile_from.as_deref().ok_or_else(invalid_data)?, &original.until)?,
            };
            profile.guard().verify_server(&context, after.unplaced().as_ref(), io.connection_generation())?;
        }
        Ok(true)
    }
}
