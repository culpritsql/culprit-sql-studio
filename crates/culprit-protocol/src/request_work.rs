//! Portable capture framing shared by native request-work points.
use crate::activity::{CodeIdentity, RequestSubject, RequestWork};
use crate::{
    CollectionStop, CollectionTarget, NativeReadContext, SourcePartition, collector_fleet::MissingIdentity,
    source_read::SourceReadExecutionScope,
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, ObservationBounds, Result, SourceState, StateSourceCoverage,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    plan::DefinitionPayload,
    time::canonical_time,
};

mod capture;
pub use capture::{FocusedRequestResult, RequestCapture};

pub const MAX_CURRENT_REQUEST_WORK_SQL_BYTES: usize = 16 * 1024;

pub fn valid_request_work_fields(
    observed_at: &str,
    actor: &ActivityKey,
    database: &str,
    scope: ActivityScopeBasis,
    statement: &DefinitionPayload,
) -> bool {
    observed_at.len() <= 64
        && canonical_time(observed_at).is_ok()
        && actor.is_valid()
        && !database.is_empty()
        && database.len() <= 1024
        && !database.chars().any(char::is_control)
        && matches!(
            scope,
            ActivityScopeBasis::RequestDatabase
                | ActivityScopeBasis::SessionDatabase
                | ActivityScopeBasis::InstanceMember
        )
        && statement.is_valid()
        && match statement {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_CURRENT_REQUEST_WORK_SQL_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}

pub fn request_work_key(
    valid: bool,
    actor: &ActivityKey,
    statement_identity: &NativeIdentity,
    database: &str,
    scope: ActivityScopeBasis,
) -> Result<String> {
    if !valid {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    crate::capture_id(&(actor, statement_identity, database, scope))
}

pub fn redact_request_statement(statement: &mut DefinitionPayload, grammar: &culprit_model::GrammarProfile) {
    statement.redact_for_grammar(grammar);
}

/// The native coordinates of a participant selected by an authenticated host.
/// The request admission and its evidence receipt stay with that host.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestOrigin<'a> {
    pub target: &'a CollectionTarget,
    pub partition: &'a SourcePartition,
    pub database_writable: Option<bool>,
    pub observed_at: &'a str,
    pub actor: &'a ActivityKey,
    /// Absent only when the original row recorded a request without an active statement.
    pub statement_identity: Option<&'a NativeIdentity>,
    /// What the request ran instead, if the server named that much.
    pub code: Option<&'a CodeIdentity>,
}

/// Owned native coordinates retained by a reader for a later acquisition.
/// The authenticated parent and its receipt remain in the host request.
#[derive(Clone)]
pub struct NativeRequestOrigin {
    target: CollectionTarget,
    partition: SourcePartition,
    database_writable: Option<bool>,
    observed_at: String,
    actor: ActivityKey,
    statement_identity: Option<NativeIdentity>,
    code: Option<CodeIdentity>,
}

impl NativeRequestOrigin {
    pub fn as_origin(&self) -> RequestOrigin<'_> {
        RequestOrigin {
            target: &self.target,
            partition: &self.partition,
            database_writable: self.database_writable,
            observed_at: &self.observed_at,
            actor: &self.actor,
            statement_identity: self.statement_identity.as_ref(),
            code: self.code.as_ref(),
        }
    }
}

impl<'a> RequestOrigin<'a> {
    pub fn work(&self) -> RequestWork<'a> {
        RequestWork::new(self.statement_identity, self.code)
    }

    /// A question about the statement itself cannot start from a request that had none.
    pub fn recorded_statement(&self) -> Result<&'a NativeIdentity> {
        self.statement_identity.ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

impl RequestOrigin<'_> {
    pub fn into_owned(self) -> NativeRequestOrigin {
        NativeRequestOrigin {
            target: self.target.clone(),
            partition: self.partition.clone(),
            database_writable: self.database_writable,
            observed_at: self.observed_at.into(),
            actor: self.actor.clone(),
            statement_identity: self.statement_identity.cloned(),
            code: self.code.cloned(),
        }
    }

    pub fn scope_changed(&self, context: &NativeReadContext) -> bool {
        !self.target.same_resource(&context.target)
            || matches!((self.database_writable, context.database_writable), (Some(before), Some(after)) if before != after)
            || match (self.partition, &context.partition) {
                (
                    SourcePartition::InstanceLocal { member: before_member, epoch: before_epoch },
                    SourcePartition::InstanceLocal { member: after_member, epoch: after_epoch },
                ) => {
                    matches!((before_member, after_member), (Some(before), Some(after)) if before != after)
                        || matches!((before_epoch, after_epoch), (Some(before), Some(after)) if before != after)
                }
                _ => false,
            }
    }

    /// The current connection supplies no native member or epoch missing in the original.
    pub fn matches_scope(&self, context: &NativeReadContext) -> bool {
        context.has_qualified_local_owner()
            && self.matches_owner(&context.target, &context.partition, context.database_writable)
    }

    /// Whether the poll said enough about the place to ask there again: which server answered, and of a database also its
    /// role. When the server started may be hidden, see [`Self::follows_scope`].
    pub fn is_placed(&self) -> bool {
        self.partition.member().is_some() && self.database_writable.is_some() == self.target.database().is_some()
    }

    /// Like [`Self::matches_scope`], also if the server hid both times when it started. Whoever reads there has to know that
    /// a session of this server can be found again without that.
    pub fn follows_scope(&self, context: &NativeReadContext) -> bool {
        let hides_its_start = || {
            context.is_valid()
                && self.partition.hidden_part() == Some(MissingIdentity::Epoch)
                && self.database_writable.is_some()
                && self.is_owned_by(&context.target, &context.partition, context.database_writable)
        };
        self.matches_scope(context) || hides_its_start()
    }

    /// Reject a contradictory lookup before opening a reader. A matching
    /// execution declaration does not replace the live context check.
    pub fn matches_execution(&self, scope: &SourceReadExecutionScope) -> bool {
        // A valid scope names its server, also if that hides its start.
        scope.is_valid() && self.is_owned_by(&scope.target(), scope.partition(), scope.database_writable())
    }

    fn matches_owner(&self, target: &CollectionTarget, partition: &SourcePartition, writable: Option<bool>) -> bool {
        matches!(self.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && self.is_owned_by(target, partition, writable)
    }

    fn is_owned_by(&self, target: &CollectionTarget, partition: &SourcePartition, writable: Option<bool>) -> bool {
        self.target.same_resource(target) && self.partition == partition && self.database_writable == writable
    }

    /// Whether a later row, which knows nothing but the statement, still shows the work of this request.
    fn runs(&self, statement: Option<&NativeIdentity>) -> bool {
        match statement {
            Some(statement) => self.work().goes_on_as(RequestWork::Statement(statement)),
            None => self.statement_identity.is_none(),
        }
    }

    pub fn matches_point(&self, actor: &ActivityKey, statement: Option<&NativeIdentity>, observed_at: &str) -> bool {
        actor == self.actor && self.runs(statement) && ObservationBounds::new(self.observed_at, observed_at).is_some()
    }
}

/// Native work validated by its producer for this acquisition. Its coordinates are borrowed
/// from the original point, independent of presentation text and of the enclosing wire variant.
pub struct RequestWorkPoint<'a> {
    pub database: &'a str,
    pub scope: ActivityScopeBasis,
    pub statement: &'a DefinitionPayload,
    pub actor: &'a ActivityKey,
    pub statement_identity: &'a NativeIdentity,
    pub observed_at: &'a str,
}

pub trait RequestWorkEvidence {
    const ENGINE: culprit_model::EngineId;

    fn point_in(&self, context: &NativeReadContext) -> Option<RequestWorkPoint<'_>>;

    /// Whether the database that the request works in takes writes, if the answer says it. The poll of a whole server
    /// doesn't know it of any database.
    fn database_writable(&self) -> Option<bool> {
        None
    }
}

impl<'a> RequestWorkPoint<'a> {
    /// Retain the selected native scope and statement only for the database or the server that supplied them.
    pub fn in_context<W: RequestWorkEvidence>(context: &NativeReadContext, work: &'a W) -> Option<Self> {
        if context.target.engine() != W::ENGINE {
            return None;
        }
        let point = work.point_in(context)?;
        let is_of_here = match RequestSubject::of(&context.target, &context.partition, point.scope)? {
            RequestSubject::Database => context.target.database()?.database == point.database,
            RequestSubject::Server => true,
        };
        is_of_here.then_some(point)
    }
}

/// One native read. Attaching the original activity receipt preserves its context and coverage.
#[derive(Clone)]
pub struct FocusedRequestRead<Row, Outcome = FocusedRequestOutcome> {
    pub context: NativeReadContext,
    pub coverage: StateSourceCoverage,
    pub outcome: Outcome,
    pub observations: Vec<Row>,
}

impl<Row> FocusedRequestRead<Row> {
    /// Bind exactly the returned rows to the observed source. A missing original remains an independent read.
    pub fn bind<Actor, Sample>(
        self,
        focus: Option<Box<crate::activity::ActivityRequestFocus<Actor>>>,
        project: fn(Row, crate::ObservedSourceId) -> Result<Sample>,
    ) -> Result<FocusedRequestRead<Sample, FocusedRequestResult<Actor>>> {
        if !self.outcome.accepts_readback(&self.coverage, self.observations.len(), true) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let outcome = FocusedRequestResult {
            focus,
            database_writable: self.context.database_writable,
            binding: self.outcome.binding,
            membership: self.outcome.membership,
        };
        let observations = self
            .observations
            .into_iter()
            .map(|row| project(row, self.coverage.source.as_str().into()))
            .collect::<Result<_>>()?;
        Ok(FocusedRequestRead { context: self.context, coverage: self.coverage, outcome, observations })
    }

    /// Report readback gaps without editing the original membership, count or coverage.
    pub fn reported_source(&self, read_complete: bool) -> Result<culprit_model::SourceOutcome> {
        let observed = self.observations.len();
        if !self.outcome.accepts_readback(&self.coverage, observed, read_complete) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        culprit_model::coverage::read_outcome(&self.coverage, observed, read_complete)
    }
}

#[derive(Clone, Copy)]
pub struct FocusedRequestOutcome {
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
}

impl FocusedRequestOutcome {
    pub fn fits_context(self, original: Option<RequestOrigin<'_>>, context: &NativeReadContext) -> bool {
        context.is_valid()
            // Only the original says that a question is about a whole server.
            && (context.target.database().is_some() || original.is_some())
            && match original {
                None => self.binding == FocusedRequestBinding::Independent,
                Some(original) => {
                    !original.scope_changed(context)
                        && ObservationBounds::new(original.observed_at, &context.observed_until).is_some()
                        && match self.binding {
                            FocusedRequestBinding::Independent => false,
                            FocusedRequestBinding::UnverifiedOriginalScope => {
                                !context.has_qualified_local_owner() || *original.partition == SourcePartition::Target
                            }
                            _ => original.follows_scope(context),
                        }
                }
            }
    }

    fn accepts_readback(self, coverage: &StateSourceCoverage, observed: usize, read_complete: bool) -> bool {
        observed <= coverage.records as usize
            && (!read_complete || observed == coverage.records as usize)
            && coverage.is_valid()
            && self.matches_coverage(coverage)
    }

    fn matches_coverage(self, coverage: &StateSourceCoverage) -> bool {
        coverage.records as usize <= crate::MAX_FOCUSED_REQUEST_OBSERVATIONS
            && self.fits_coverage(coverage.records, coverage.state)
    }

    pub fn fits_coverage(self, records: u32, state: SourceState) -> bool {
        match self.membership {
            FocusedRequestMembership::Observed => {
                records == 1
                    && !matches!(
                        self.binding,
                        FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged
                    )
            }
            FocusedRequestMembership::NotObserved => records == 0,
            FocusedRequestMembership::Unavailable => {
                records == 0
                    && matches!(state, SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable)
            }
        }
    }

    pub fn matches_work<W: RequestWorkEvidence>(
        self,
        original: Option<RequestOrigin<'_>>,
        context: &NativeReadContext,
        work: &W,
    ) -> bool {
        RequestWorkPoint::in_context(context, work).is_some_and(|point| {
            self.matches_point(original, context, point.actor, Some(point.statement_identity), point.observed_at)
        })
    }

    pub fn matches_point(
        self,
        original: Option<RequestOrigin<'_>>,
        context: &NativeReadContext,
        actor: &ActivityKey,
        statement: Option<&NativeIdentity>,
        observed_at: &str,
    ) -> bool {
        self.membership == FocusedRequestMembership::Observed
            && ObservationBounds::new(&context.observed_from, &context.observed_until)
                .is_some_and(|bounds| bounds.contains(observed_at))
            && original.is_none_or(|original| original.matches_point(actor, statement, observed_at))
    }
}
#[cfg(test)]
mod place_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        DatabaseIdentity, EngineId, NativeActivityIdentity, SharedResourceIdentity, SharedResourceKind,
    };

    #[test]
    fn focused_readback_can_omit_an_observed_point_but_cannot_replace_the_native_outcome_or_count() {
        let observed = FocusedRequestOutcome {
            binding: FocusedRequestBinding::Independent,
            membership: FocusedRequestMembership::Observed,
        };
        let one = StateSourceCoverage::collected("request".into(), 1);
        assert!(observed.accepts_readback(&one, 1, true));
        assert!(observed.accepts_readback(&one, 0, false));
        assert!(!observed.accepts_readback(&one, 0, true));
        assert!(!observed.accepts_readback(&one, 2, false));
        let empty = StateSourceCoverage::observed("request".into(), 0, true);
        let missing = FocusedRequestOutcome { membership: FocusedRequestMembership::NotObserved, ..observed };
        assert!(missing.accepts_readback(&empty, 0, true));
        assert!(!observed.accepts_readback(&empty, 0, true));
        assert!(!missing.accepts_readback(&one, 0, false));
    }

    #[test]
    fn current_native_scope_cannot_fill_missing_original_authority_or_relax_an_original_role() {
        let engine = EngineId::from_static("example");
        let target = CollectionTarget::Database(DatabaseIdentity::server(
            engine.clone(),
            "orders",
            "orders.example.test",
            1234,
            None,
        ));
        let member = SharedResourceIdentity {
            engine,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("instance"),
            native: NativeIdentity::new("member"),
        };
        let mut current = NativeReadContext {
            target: target.clone(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("generation".into()) },
            observed_from: "2026-03-04T12:00:00Z".into(),
            observed_until: "2026-03-04T12:01:00Z".into(),
            database_writable: Some(true),
        };
        let actor = ActivityKey {
            session: NativeActivityIdentity { id: "17".into(), generation: "session".into() },
            request: Some(NativeActivityIdentity { id: "22".into(), generation: "request".into() }),
            transaction: None,
        };
        let statement_identity = NativeIdentity::new("statement");
        let original_partition = current.partition.clone();
        let mut original = RequestOrigin {
            target: &target,
            partition: &SourcePartition::Target,
            database_writable: None,
            observed_at: "2026-03-04T12:00:05Z",
            actor: &actor,
            statement_identity: Some(&statement_identity),
            code: None,
        };
        assert!(!original.scope_changed(&current));
        assert!(!original.matches_scope(&current));
        original.partition = &original_partition;
        original.database_writable = Some(true);
        assert!(original.matches_scope(&current));
        let scope = crate::LocalResourceReadScope::from_context(&current).unwrap();
        assert!(original.matches_execution(&scope.clone().into()));
        let of_a_copy = crate::LocalResourceReadScope { database_writable: Some(false), ..scope.clone() };
        assert!(!original.matches_execution(&of_a_copy.into()));
        let without_start = Some(crate::source_read::WithoutStart::SameRequest);
        let contradictory = crate::LocalResourceReadScope { without_start, ..scope };
        assert!(!original.matches_execution(&contradictory.into()), "it says its start and that it hides it");
        let mut unknown = current.clone();
        let CollectionTarget::Database(database) = &mut unknown.target else { unreachable!() };
        database.database.clear();
        let unresolved = RequestOrigin { target: &unknown.target, ..original };
        assert!(unresolved.scope_changed(&unknown));
        assert!(!unresolved.matches_scope(&unknown));

        current.database_writable = Some(false);
        assert!(original.scope_changed(&current));
        assert!(!original.matches_scope(&current));

        // Without the start of the server only a caller that can follow its sessions may go on.
        let mut hidden = current.clone();
        let SourcePartition::InstanceLocal { epoch, .. } = &mut hidden.partition else { unreachable!() };
        let start = epoch.take();
        assert!(!original.follows_scope(&hidden), "the question knows the start, and the server hides it now");
        let hidden_partition = hidden.partition.clone();
        original = RequestOrigin { partition: &hidden_partition, database_writable: Some(false), ..original };
        assert!(original.follows_scope(&hidden) && !original.matches_scope(&hidden));
        hidden.database_writable = Some(true);
        assert!(!original.follows_scope(&hidden), "another role");
        hidden.database_writable = Some(false);
        let SourcePartition::InstanceLocal { epoch, .. } = &mut hidden.partition else { unreachable!() };
        *epoch = start;
        assert!(
            !original.follows_scope(&hidden),
            "the server shows its start now, and nobody knows whether it's the same"
        );
        hidden.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(!original.follows_scope(&hidden), "nobody knows which server answers");

        assert!(original.matches_point(&actor, Some(&statement_identity), "2026-03-04T12:00:05Z"));
        assert!(!original.matches_point(&actor, Some(&statement_identity), "2026-03-04T12:00:04Z"));
        assert!(!original.matches_point(&actor, None, "2026-03-04T12:00:05Z"));
        original.statement_identity = None;
        assert!(original.matches_point(&actor, None, "2026-03-04T12:00:05Z"));
        assert!(!original.matches_point(&actor, Some(&statement_identity), "2026-03-04T12:00:05Z"));
    }

    /// The later row of a request can show the statement that the server didn't name before.
    #[test]
    fn a_request_without_a_statement_matches_a_later_row_of_its_own_code_only() {
        let target = crate::CollectionTarget::Database(culprit_model::DatabaseIdentity::server(
            culprit_model::EngineId::from_static("synthetic"),
            "shop",
            "fixture.invalid",
            1,
            None,
        ));
        let actor = ActivityKey {
            session: NativeActivityIdentity { id: "17".into(), generation: "session".into() },
            request: Some(NativeActivityIdentity { id: "22".into(), generation: "request".into() }),
            transaction: None,
        };
        let code = CodeIdentity::new(NativeIdentity::new("batch"));
        let original = RequestOrigin {
            target: &target,
            partition: &SourcePartition::Target,
            database_writable: None,
            observed_at: "2026-03-04T12:00:05Z",
            actor: &actor,
            statement_identity: None,
            code: Some(&code),
        };
        assert_eq!(original.work(), RequestWork::Code(&code));
        assert_eq!(original.into_owned().as_origin().work(), RequestWork::Code(&code));
        let matches = |handle: Option<&str>| {
            let statement = handle.map(|handle| NativeIdentity::new(handle).qualified("start", "0"));
            original.matches_point(&actor, statement.as_ref(), "2026-03-04T12:00:06Z")
        };
        assert!(matches(None));
        assert!(matches(Some("batch")));
        assert!(!matches(Some("another")));
    }
}
