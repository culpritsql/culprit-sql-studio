//! A recovery sample belongs to an observed read-only request on a qualified local member.
//! Engines validate the pair of native endpoints before exposing the verified window.
use crate::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use crate::declared_reads::{NestedTexts, ReadRow, Shared, Texts};
use crate::own_datasets::OwnQuestions;
use crate::own_rows::{FactOwner, MemberReads};
use crate::request_work::NativeRequestOrigin;
use crate::required_answers::ReplacedPart;
use crate::source_read::{
    QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotRows,
    SourceReadExecutionScope,
};
use crate::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity,
    TelemetryStream,
};
use culprit_model::{
    ActivityKey, MeasurementScope, NativeActivityIdentity, NativeIdentity, ObservationBounds, Result,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

/// Owns the question about the recovery of a readable secondary, because several engines ask it with one rule.
pub struct SecondaryRecovery;

impl FactOwner for SecondaryRecovery {
    type Dataset = Infallible;
    type Question = ();
    const MEMBER_READS: Option<MemberReads<Infallible>> = None;
}

impl OwnQuestions for SecondaryRecovery {
    const QUESTIONS: &'static [()] = &[()];

    fn definition((): ()) -> QuestionDefinition<crate::DatasetFields<Infallible>> {
        QuestionDefinition::Snapshot(SnapshotQuestion {
            policy: ReadPolicy {
                order: 4,
                authority: ReadAuthority::ReadableSecondary,
                needs_same: SameAs::Run,
                source: ReadSource::Fixed(crate::READABLE_SECONDARY_RECOVERY_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| culprit_model::message!("view.secondary_recovery.question")),
                missing_right: None,
                without_answer: |why| culprit_model::message!("view.secondary_recovery.without_answer", why = why),
            },
            dataset: crate::DatasetFields::ReadableSecondaryRecovery,
            rows: SnapshotRows::Restricted,
        })
    }

    fn admit_before((): ()) -> Option<()> {
        None
    }

    fn history_reuse((): ()) -> Option<(Message, [Message; 2])> {
        None
    }
}

/// Whether something seen here can be about a database that takes no writes. The poll of a whole server names no role.
fn can_be_a_secondary(target: &CollectionTarget, writable: Option<bool>) -> bool {
    match target {
        CollectionTarget::Database(_) => writable == Some(false),
        CollectionTarget::Shared(_) => writable.is_none(),
        CollectionTarget::ConfiguredConnection(_) => false,
    }
}

/// The request that reads from the secondary, as a poll saw it. It justifies the question.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct SecondaryReader<Activity> {
    pub request: Box<ActivityRequestFocus<Activity>>,
    /// The answer that says that its database takes no writes, if the poll looked at a whole server.
    #[serde(deserialize_with = "Option::deserialize")]
    pub seen: Option<Box<DiagnosticEvidenceRef>>,
}

impl<Activity> SecondaryReader<Activity> {
    /// Whether it's known that the request reads from a secondary: by the poll of its database, or by an answer.
    pub fn reads_from_a_secondary(&self) -> bool {
        can_be_a_secondary(&self.request.target, self.request.database_writable)
            && self.seen.is_some() == self.request.target.database().is_none()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryReaderRole {
    GrantedRelationHolder,
    NativeRedoBlocker,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReaderEvidence {
    pub session: NativeActivityIdentity,
    pub observed_from: String,
    pub observed_until: String,
    pub role: RecoveryReaderRole,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReadableSecondaryRecoveryReport<ConflictChange> {
    pub source_state: culprit_model::coverage::SourceState,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub readers: Vec<RecoveryReaderEvidence>,
    pub conflict_changes: Vec<ConflictChange>,
    pub limitations: Vec<ReportText>,
}

/// Borrow the original request only after its receipt and execution scope agree.
pub trait RecoveryFocus {
    fn original_recovery_request(&self, context: &NativeReadContext) -> Option<RecoveryRequest<'_>>;
}

pub struct RecoveryRequest<'a> {
    pub parent: &'a DiagnosticEvidenceRef,
    pub key: &'a ActivityKey,
    pub statement: &'a NativeIdentity,
    pub observed_at: &'a str,
    pub database_writable: Option<bool>,
}

/// Endpoints belong to one engine. The common receipt establishes whether both
/// endpoints are required and which request, role and clocks they must attest.
pub trait RecoveryEndpoint: Sized {
    /// Whether each endpoint says itself which database it's about and that it takes no writes. Without that, nobody can
    /// ask after the poll of a whole server.
    const NAMES_ITS_ROLE: bool;
    fn observed_at(&self) -> &str;
    fn accepts<Focus>(window: &RecoveryWindow<'_, Focus>, pair: Option<(&Self, &Self)>) -> bool;
    fn blocking_readers(&self, after: &Self, session: &NativeActivityIdentity) -> Vec<RecoveryReaderEvidence>;
}

/// The native reader keeps the exact origin it selected until the authenticated
/// activity receipt is attached. Both phases carry the same endpoints and times.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, bound(deserialize = "Focus: Deserialize<'de>, Endpoint: Deserialize<'de>"))]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SecondaryRecoveryPoint<Focus, Endpoint> {
    pub context: NativeReadContext,
    pub focus: Box<Focus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<Box<Endpoint>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<Box<Endpoint>>,
}

impl<Endpoint> SecondaryRecoveryPoint<NativeRequestOrigin, Endpoint> {
    pub fn bind_original<N: RequestSession, L: ActivityLock>(
        self,
        original: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> Result<SecondaryRecoveryPoint<ActivityRequestFocus<RequestPoint<N, L>>, Endpoint>>
    where
        RequestPoint<N, L>: Clone,
    {
        if self.focus.as_origin() != original.request_origin() {
            return Err(crate::CollectionStop::SourceChanged.error());
        }
        Ok(SecondaryRecoveryPoint {
            context: self.context,
            focus: Box::new(original.clone()),
            observed_at: self.observed_at,
            checked_until: self.checked_until,
            binding: self.binding,
            membership: self.membership,
            request_end: self.request_end,
            before: self.before,
            after: self.after,
        })
    }
}

impl<N: RequestSession, L: ActivityLock, Endpoint: RecoveryEndpoint>
    SecondaryRecoveryPoint<ActivityRequestFocus<RequestPoint<N, L>>, Endpoint>
{
    /// Both endpoints must prove the same request and interval before anything of the row is published.
    pub fn replaced_parts(&self) -> Result<Vec<ReplacedPart>>
    where
        ActivityRequestFocus<RequestPoint<N, L>>: Serialize,
    {
        let window = self.verified_window().ok_or_else(|| {
            culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "evidence.worker_projection.secondary_recovery"
            )
        })?;
        let read = SourceReadExecutionScope::under(SecondaryRecovery::definition(()).policy(), window.context())?;
        Ok(vec![
            ReplacedPart::read_context(read.key()?, window.context()),
            ReplacedPart::request_focus(window.focus())?,
        ])
    }
}

impl<Focus: RecoveryFocus, Endpoint: RecoveryEndpoint> SecondaryRecoveryPoint<Focus, Endpoint> {
    pub fn verified_window(&self) -> Option<RecoveryWindow<'_, Focus>> {
        let context = &self.context;
        let request = self.focus.original_recovery_request(context)?;
        if !context.has_qualified_local_owner()
            || !can_be_a_secondary(&context.target, context.database_writable)
            || !can_be_a_secondary(&context.target, request.database_writable)
            || !(Endpoint::NAMES_ITS_ROLE || context.target.database().is_some())
            || request.key.request.is_none()
            || !self.valid_membership()
        {
            return None;
        }
        ObservationBounds::new(request.observed_at, &context.observed_from)?;
        let capture = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        let bounds = ObservationBounds::new(&self.observed_at, &self.checked_until)?;
        if !capture.contains(&self.observed_at) || !capture.contains(&self.checked_until) {
            return None;
        }
        let window = RecoveryWindow {
            context,
            focus: self.focus.as_ref(),
            membership: self.membership,
            observed_at: &self.observed_at,
            request,
            bounds,
        };
        let pair = match (window.observed(), self.before.as_deref(), self.after.as_deref()) {
            (false, None, None) => None,
            (true, Some(first), Some(last))
                if window.bounds.contains(first.observed_at()) && window.bounds.contains(last.observed_at()) =>
            {
                ObservationBounds::new(first.observed_at(), last.observed_at())?;
                Some((first, last))
            }
            _ => return None,
        };
        Endpoint::accepts(&window, pair).then_some(window)
    }

    pub fn is_valid(&self) -> bool {
        self.verified_window().is_some()
    }

    pub fn key(&self) -> Result<String> {
        self.verified_window().ok_or_else(|| crate::CollectionStop::InvalidPage.error())?.key()
    }

    /// The same statement must still be present at the final check. Neither
    /// endpoint proves uninterrupted blocking between the two observations.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        if self.request_end != BlockingRequestState::SameStatement {
            return vec![];
        }
        let Some(window) = self.verified_window() else { return vec![] };
        match (&self.before, &self.after) {
            (Some(before), Some(after)) => before.blocking_readers(after, window.session()),
            _ => vec![],
        }
    }

    fn valid_membership(&self) -> bool {
        matches!(
            (self.binding, self.membership, self.request_end),
            (
                FocusedRequestBinding::Matched,
                FocusedRequestMembership::Observed,
                BlockingRequestState::SameStatement | BlockingRequestState::Missing | BlockingRequestState::Changed
            ) | (
                FocusedRequestBinding::ParticipantMissing | FocusedRequestBinding::ParticipantChanged,
                FocusedRequestMembership::NotObserved,
                BlockingRequestState::NotRead
            )
        )
    }
}

/// The row is the same on every engine with such a read. Only its endpoints differ, and they hold no text.
impl<N, L, Endpoint> ReadRow for SecondaryRecoveryPoint<ActivityRequestFocus<RequestPoint<N, L>>, Endpoint>
where
    N: RequestSession,
    L: ActivityLock,
    Endpoint: RecoveryEndpoint + 'static,
{
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[],
        asked: &["focus/original/**"],
        record: |point, fields| fields.add_request("focus/original", &*point.focus),
        mask: |point, grammar| point.focus.original.redact_for_grammar(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |point| point.context.target.measurement_scope();

    fn key(&self) -> Result<String> {
        Self::key(self)
    }

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

pub struct RecoveryWindow<'a, Focus> {
    context: &'a NativeReadContext,
    focus: &'a Focus,
    observed_at: &'a str,
    membership: FocusedRequestMembership,
    request: RecoveryRequest<'a>,
    bounds: ObservationBounds,
}

impl<'a, Focus> RecoveryWindow<'a, Focus> {
    pub fn context(&self) -> &'a NativeReadContext {
        self.context
    }

    pub fn focus(&self) -> &'a Focus {
        self.focus
    }

    pub fn membership(&self) -> FocusedRequestMembership {
        self.membership
    }

    pub fn observed(&self) -> bool {
        self.membership() == FocusedRequestMembership::Observed
    }

    pub fn bounds(&self) -> &ObservationBounds {
        &self.bounds
    }

    pub fn session(&self) -> &'a NativeActivityIdentity {
        &self.request.key.session
    }

    pub fn statement(&self) -> &'a NativeIdentity {
        self.request.statement
    }

    pub fn key(&self) -> Result<String> {
        crate::capture_digest(&(
            "readable-secondary-recovery-v1",
            self.context(),
            self.request.parent,
            self.request.key,
            self.request.statement,
            self.observed_at,
        ))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadableSecondaryRecoveryAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: culprit_model::coverage::SourceState,
    /// Whether a database without a replay gets its changes from restored backups, if its server said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub gets_restores: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub observation: Option<DiagnosticEvidenceRef>,
}

crate::about_one_request!(ReadableSecondaryRecoveryAnswer);

impl ReadableSecondaryRecoveryAnswer {
    pub fn is_valid_for(&self, supports_engine: impl FnOnce(culprit_model::EngineId) -> bool) -> bool {
        self.result.follows_local_read(
            self.basis_context.target.engine(),
            ReadAuthority::ReadableSecondary,
            &self.basis,
            &self.basis_context,
            &self.result_context,
        ) && self.basis.stream == TelemetryStream::ActivityObservations
            && can_be_a_secondary(&self.basis_context.target, self.basis_context.database_writable)
            && can_be_a_secondary(&self.result_context.target, self.result_context.database_writable)
            && supports_engine(self.result_context.target.engine())
            && (self.gets_restores.is_none()
                || self.source_state == culprit_model::coverage::SourceState::NotApplicable)
            && self.result.admits_operational_singleton(
                crate::READABLE_SECONDARY_RECOVERY_SOURCE,
                self.source_state,
                self.observation.as_ref(),
            )
    }

    pub fn matches_window<Row>(
        &self,
        window: &RecoveryWindow<'_, ActivityRequestFocus<Row>>,
        supports_engine: impl FnOnce(culprit_model::EngineId) -> bool,
    ) -> bool {
        self.is_valid_for(supports_engine)
            && window.context() == &self.result_context
            && window.focus().parent == self.basis
            && self.observation.as_ref().is_some_and(|r| {
                window.key().is_ok_and(|key| {
                    r.native_key
                        == NativeRecordIdentity::Operational {
                            source: crate::READABLE_SECONDARY_RECOVERY_SOURCE.into(),
                            key,
                        }
                })
            })
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        std::iter::once(&self.basis).chain(self.observation.iter())
    }
}

#[cfg(test)]
mod tests;
