//! One held authority sequence surrounds the same census frame and any explicitly eligible SQL enrichment.
use super::database_context::Context;
use super::{ActivityBaseline, ActivityFrame, ActivityReader, database_context};
use crate::{activity::reads::query_memory::Reservations, rights};
use culprit_model::{ErrorCode, MeasurementScope, Result, SourceFailure, coverage::WhyPartial, error::SourceRefusal};
use culprit_protocol::activity::ActivityPopulation;
use culprit_protocol::{ActivitySnapshotDescription, CollectionStop, NativeReadContext, SourcePartition};

pub struct PendingActivityFrame {
    pub baseline: ActivityBaseline,
    before: AuthorityRead,
    authority: ActivityAuthorityPolicy,
    census_scope: super::census_scope::CensusScope,
    profile: Option<super::ActivityApproval>,
    asks_for_a_replica: bool,
}
pub struct CompletedActivityFrame {
    pub context: NativeReadContext,
    pub snapshot: ActivitySnapshotDescription,
    pub frame: ActivityFrame,
    pub reservations: Reservations,
    pub action_context: Option<NativeReadContext>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActivityAuthorityPolicy {
    RetainPartialBaseline,
    AdministrativeCandidates,
    MetadataOnly,
}
enum MetadataProjection<'a> {
    Standard,
    Census,
    Blocking(&'a crate::activity::blocking::BlockingLookup),
}

impl PendingActivityFrame {
    pub async fn begin<R: crate::session::SqlServerSession>(
        reader: &mut ActivityReader<R>,
        authority: ActivityAuthorityPolicy,
    ) -> Result<Self> {
        Self::begin_with_projection(reader, authority, MetadataProjection::Standard, None).await
    }
    pub async fn begin_blocking<R: crate::session::SqlServerSession>(
        reader: &mut ActivityReader<R>,
        focus: &crate::activity::blocking::BlockingLookup,
    ) -> Result<Self> {
        Self::begin_with_projection(
            reader,
            ActivityAuthorityPolicy::AdministrativeCandidates,
            MetadataProjection::Blocking(focus),
            None,
        )
        .await
    }
    pub async fn begin_profiled_blocking<R: crate::session::SqlServerSession>(
        reader: &mut ActivityReader<R>,
        focus: &crate::activity::blocking::BlockingLookup,
        profile: &super::ActivityApproval,
    ) -> Result<Self> {
        Self::begin_with_projection(
            reader,
            ActivityAuthorityPolicy::AdministrativeCandidates,
            MetadataProjection::Blocking(focus),
            Some(profile.clone()),
        )
        .await
    }
    pub async fn begin_census<R: crate::session::SqlServerSession>(reader: &mut ActivityReader<R>) -> Result<Self> {
        Self::begin_with_projection(
            reader,
            ActivityAuthorityPolicy::RetainPartialBaseline,
            MetadataProjection::Census,
            None,
        )
        .await
    }
    pub async fn begin_profiled_census<R: crate::session::SqlServerSession>(
        reader: &mut ActivityReader<R>,
        profile: &super::ActivityApproval,
    ) -> Result<Self> {
        Self::begin_with_projection(
            reader,
            ActivityAuthorityPolicy::RetainPartialBaseline,
            MetadataProjection::Census,
            Some(profile.clone()),
        )
        .await
    }
    async fn begin_with_projection<R: crate::session::SqlServerSession>(
        reader: &mut ActivityReader<R>,
        authority: ActivityAuthorityPolicy,
        projection: MetadataProjection<'_>,
        profile: Option<super::ActivityApproval>,
    ) -> Result<Self> {
        let census_scope = reader.census_scope.clone();
        if matches!(&projection, MetadataProjection::Standard) && !census_scope.is_database() {
            return Err(crate::row::invalid_data());
        }
        let before = if let Some(profile) = &profile {
            profile.guard().ensure_active()?;
            AuthorityRead::observed(database_context::profiled(reader).await?)
        } else if authority != ActivityAuthorityPolicy::MetadataOnly {
            AuthorityRead::admit(database_context::initial(reader).await, authority)?
        } else {
            AuthorityRead::unobserved()
        };
        if !census_scope.is_database() {
            before.required()?;
        }
        census_scope.validate_authority(before.context.as_ref(), reader.io.connection_generation())?;
        if let Some(profile) = &profile {
            let context = before.context.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
            let (edition, major) = (context.activity.edition, context.activity.major);
            match projection {
                MetadataProjection::Blocking(_) => profile.check_release_to_ask_who_blocks(edition, major)?,
                _ => profile.check_release(edition, major)?,
            }
            let server = census_scope.native_context(context, context)?;
            let hidden = context.unplaced();
            profile.guard().bind_server(&server, hidden.as_ref(), reader.io.connection_generation())?;
        }
        let baseline = match projection {
            MetadataProjection::Standard if profile.is_some() => return Err(CollectionStop::SourceChanged.error()),
            MetadataProjection::Standard => reader.observe_baseline().await?,
            MetadataProjection::Census => reader.observe_census_baseline().await?,
            MetadataProjection::Blocking(focus) => reader.observe_blocking_baseline(focus, before.required()?).await?,
        };
        census_scope.validate_initial_frame(before.context.as_ref(), &baseline.frame.context)?;
        Ok(Self { baseline, before, authority, census_scope, profile, asks_for_a_replica: reader.asks_for_a_replica })
    }
    /// The original paid bound remains owned by this pending frame through its existing final recheck.
    pub fn native_authority(&self) -> Result<&Context> {
        self.before.required()
    }
    pub fn require_complete(&mut self) -> Result<()> {
        if let Some(error) = self.baseline.restriction.take() {
            return Err(error);
        }
        if let Some(stop) = self.baseline.coverage.stopped {
            return Err(stop.error());
        }
        Ok(())
    }
    pub async fn finish<R: crate::session::SqlServerSession>(
        self,
        reader: &mut ActivityReader<R>,
    ) -> Result<CompletedActivityFrame> {
        let after = self.check_again(reader).await?;
        self.complete(after, reader.io.connection_generation())
    }

    /// A live view keeps its sessions if the server doesn't answer this check in time. It only can't end any of them
    /// then, because nothing proves that they are still those of the same server. The second value says that this happened.
    pub async fn finish_view<R: crate::session::SqlServerSession>(
        self,
        reader: &mut ActivityReader<R>,
    ) -> Result<(CompletedActivityFrame, bool)> {
        let (after, is_late) = match self.check_again(reader).await {
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::TimedOut => {
                (AuthorityRead { context: None, failure: Some(error.code.into()) }, true)
            }
            after => (after?, false),
        };
        Ok((self.complete(after, reader.io.connection_generation())?, is_late))
    }

    async fn check_again<R: crate::session::SqlServerSession>(
        &self,
        reader: &mut ActivityReader<R>,
    ) -> Result<AuthorityRead> {
        if self.census_scope != reader.census_scope {
            return Err(CollectionStop::SourceChanged.error());
        }
        let before = self.before.context.as_ref();
        self.census_scope.validate_authority(before, reader.io.connection_generation())?;
        let read = match before {
            Some(context) => database_context::recheck(reader, context).await,
            None if self.authority == ActivityAuthorityPolicy::RetainPartialBaseline => {
                database_context::initial(reader).await
            }
            None => return Ok(AuthorityRead::unobserved()),
        };
        AuthorityRead::admit(read, self.authority)
    }

    fn complete(self, after: AuthorityRead, connection: Option<u64>) -> Result<CompletedActivityFrame> {
        let Self { mut baseline, before, authority, census_scope, profile, asks_for_a_replica } = self;
        census_scope.validate_authority(after.context.as_ref(), connection)?;
        // Administrative candidates preserve the pre-existing stronger refusal of changed observed authority,
        // including when that authority cannot establish a qualified native member.
        let action_context = if authority == ActivityAuthorityPolicy::AdministrativeCandidates {
            match (&before.context, &after.context) {
                (Some(before), Some(after)) => {
                    let context = census_scope.native_context(before, after)?;
                    (before.is_qualified() && after.is_qualified()).then_some(context)
                }
                _ => None,
            }
        } else {
            None
        };
        if before.context.is_none() || after.context.is_none() {
            // Optional columns were admitted by the initial held profile. A missing final authority cannot
            // attest that profile; retain the independent activity frame and its explicit coverage gap.
            for record in &mut baseline.frame.records {
                if let Some(counters) = &mut record.facts.request_counters {
                    counters.page_server_reads = None;
                }
            }
        }
        for context in [&before.context, &after.context].into_iter().flatten() {
            if !context.matches_frame(&baseline.frame.context) {
                return Err(CollectionStop::SourceChanged.error());
            }
        }
        if let (Some(before), Some(after)) = (&before.context, &after.context)
            && before.connection_changed(after)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let qualified = match (&before.context, &after.context) {
            (Some(before), Some(after)) if before.is_qualified() && after.is_qualified() => {
                if !before.same_source(after) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                true
            }
            _ => false,
        };
        let hidden_start = match (&before.context, &after.context) {
            (Some(before), Some(after)) if !qualified => {
                let sessions: Vec<_> = baseline.frame.records.iter().map(|record| &record.facts.key.session).collect();
                before.hidden_start(after, &sessions)?
            }
            _ => None,
        };
        let follows_sessions = qualified || hidden_start.is_some();
        let database_wide =
            [&before.context, &after.context].into_iter().flatten().all(|context| context.database_wide);
        if !database_wide || !follows_sessions {
            let failure = if database_wide {
                before.failure.or(after.failure).or_else(|| baseline.coverage.failure())
            } else {
                Some(SourceFailure::missing(rights::STATE.named))
            };
            baseline.coverage = baseline.coverage.with_failure(failure);
            baseline.coverage.stopped.get_or_insert(CollectionStop::SourceUnavailable);
        }
        if qualified {
            let started_at = before.context.as_ref().and_then(Context::server_started_at);
            baseline.coverage = baseline.coverage.with_server_start(started_at);
        } else if hidden_start.is_some() {
            baseline.coverage = baseline.coverage.with_hidden_start(hidden_start);
        } else {
            let unplaced = before.context.as_ref().and_then(Context::unplaced);
            baseline.coverage = baseline.coverage.with_unplaced(unplaced).partial_at_least(WhyPartial::UnknownServer);
        }
        let observed_from = before
            .context
            .as_ref()
            .map_or_else(|| baseline.frame.context.at.clone(), |context| context.activity.at.clone());
        let observed_until = after
            .context
            .as_ref()
            .map_or_else(|| baseline.frame.context.at.clone(), |context| context.activity.at.clone());
        let mut context = match &before.context {
            Some(before) => before.capture_context()?,
            None => baseline.frame.context.clone(),
        };
        if !qualified {
            context.epoch = None;
        }
        let at = baseline.frame.context.at.clone();
        let mut database_writable = baseline.frame.context.writable;
        let member = before.context.as_ref().and_then(Context::source_instance);
        let mut partition = SourcePartition::InstanceLocal { member, epoch: context.epoch.clone() };
        let mut target = context.database.clone().into();
        let mut scope = MeasurementScope::Database;
        if !census_scope.is_database() {
            let initial = before.context.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let final_context = after.context.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            let native = census_scope.native_context(initial, final_context)?;
            target = native.target;
            context.epoch = native.partition.native_epoch().map(str::to_owned);
            partition = native.partition;
            database_writable = None;
            scope = MeasurementScope::Server;
        }
        let only_writer = follows_sessions && crate::replica::is_only_writer(&target, &partition, database_writable);
        let not_a_replica = asks_for_a_replica && database_writable == Some(true);
        let observations = baseline.frame.records.len() as u32;
        let activity = ActivitySnapshotDescription {
            epoch: context.epoch,
            database_writable,
            observed_from,
            observed_until,
            at,
            scope,
            population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
            native_rows: baseline.native_rows,
            counted: baseline.counted,
            observations,
            coverage: baseline.coverage.from_only_writer(only_writer).with_not_a_replica(not_a_replica),
        };
        if !activity.is_valid() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target,
            partition,
            observed_from: activity.observed_from.clone(),
            observed_until: activity.observed_until.clone(),
            database_writable: activity.database_writable,
        };
        if let Some(profile) = profile {
            if !context.is_valid() {
                return Err(CollectionStop::InvalidPage.error());
            }
            let hidden = after.context.as_ref().and_then(Context::unplaced);
            profile.guard().verify_server(&context, hidden.as_ref(), connection)?;
        }
        let ActivityBaseline { frame, reservations, .. } = baseline;
        Ok(CompletedActivityFrame { context, snapshot: activity, frame, reservations, action_context })
    }
}

/// A completed metadata authority failure cannot erase the independent native actor frame. Terminal
/// ownership/budget failures still stop all follow-up work and require the enclosing source to close.
struct AuthorityRead {
    context: Option<Context>,
    failure: Option<SourceFailure>,
}
impl AuthorityRead {
    fn observed(context: Context) -> Self {
        Self { failure: context.qualification_error.clone(), context: Some(context) }
    }
    fn unobserved() -> Self {
        Self { context: None, failure: None }
    }
    /// For a question that means nothing without the server that it's about. If that server refused to say who it is, the
    /// refusal is the answer.
    fn required(&self) -> Result<&Context> {
        let is_refused = self.failure.as_ref().map(SourceFailure::code) == Some(ErrorCode::PermissionDenied);
        self.context.as_ref().ok_or_else(|| {
            if is_refused {
                SourceRefusal::missing_right(rights::SERVER_STATE.named).into_error()
            } else {
                CollectionStop::SourceUnavailable.error()
            }
        })
    }
    fn admit(result: Result<Context>, policy: ActivityAuthorityPolicy) -> Result<Self> {
        match result {
            Ok(context) => Ok(Self::observed(context)),
            Err(error) if crate::session::stops_remaining_reads(&error) => Err(error),
            Err(error)
                if policy == ActivityAuthorityPolicy::AdministrativeCandidates
                    && !matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported)
                    && !matches!(
                        error.detail,
                        Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceUnavailable))
                    ) =>
            {
                Err(error)
            }
            Err(error) => {
                Ok(Self { context: None, failure: Some(SourceFailure::of(&error, rights::SERVER_STATE.named)) })
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_optional_authority_failure_retains_a_partial_baseline_but_not_an_administrative_identity() {
        let denied = culprit_model::Error::new(ErrorCode::PermissionDenied, "fixture denied");
        for policy in
            [ActivityAuthorityPolicy::RetainPartialBaseline, ActivityAuthorityPolicy::AdministrativeCandidates]
        {
            let retained = AuthorityRead::admit(Err(denied.clone()), policy).unwrap();
            assert!(retained.context.is_none());
            assert_eq!(retained.failure, Some(SourceFailure::missing(rights::SERVER_STATE.named)));
        }
        let malformed = CollectionStop::InvalidPage.error();
        assert!(AuthorityRead::admit(Err(malformed.clone()), ActivityAuthorityPolicy::RetainPartialBaseline).is_ok());
        let refused = AuthorityRead::admit(Err(malformed.clone()), ActivityAuthorityPolicy::AdministrativeCandidates)
            .err()
            .unwrap();
        assert_eq!((refused.code, refused.detail), (malformed.code, malformed.detail));
    }

    #[test]
    fn a_question_about_a_server_that_refused_to_say_who_it_is_ends_with_the_refusal() {
        let answer = |code: ErrorCode| {
            let error = AuthorityRead { context: None, failure: Some(code.into()) }.required().err().unwrap();
            (error.code, error.message, error.detail)
        };
        let refused = SourceRefusal::missing_right(rights::SERVER_STATE.named).into_error();
        assert!(refused.message.contains("VIEW DATABASE STATE"), "{}", refused.message);
        assert_eq!(answer(ErrorCode::PermissionDenied), (refused.code, refused.message, refused.detail));
        let unavailable = CollectionStop::SourceUnavailable.error();
        assert_eq!(answer(ErrorCode::Timeout), (unavailable.code, unavailable.message, unavailable.detail));
    }

    #[test]
    fn native_uncertainty_budget_cancellation_and_source_change_stop_both_consumers_without_an_authority_retry() {
        for stop in [
            CollectionStop::Cancelled,
            CollectionStop::TimedOut,
            CollectionStop::ByteLimit,
            CollectionStop::SourceChanged,
            CollectionStop::CancellationUnconfirmed,
        ] {
            for policy in
                [ActivityAuthorityPolicy::RetainPartialBaseline, ActivityAuthorityPolicy::AdministrativeCandidates]
            {
                let refused = AuthorityRead::admit(Err(stop.error()), policy).err().unwrap();
                assert_eq!(refused.detail, Some(culprit_model::ErrorDetail::CollectionStopped(stop)));
            }
        }
    }
}
