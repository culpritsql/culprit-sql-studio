//! A recovery sample belongs to an observed read-only request on a qualified local member.
//! Engines validate the pair of native endpoints before exposing the verified window.
use crate::source_read::{QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SnapshotQuestion, SnapshotRows};
use crate::{DiagnosticEvidenceRef, NativeReadContext};
use culprit_model::{
    ActivityKey, NativeActivityIdentity, NativeIdentity, ObservationBounds, Result,
    i18n::ReportText,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

impl<Native> QuestionDefinition<crate::DatasetFields<Native>> {
    pub const fn secondary_recovery() -> Self {
        Self::Snapshot(SnapshotQuestion {
            policy: ReadPolicy {
                order: 4,
                authority: ReadAuthority::ReadableSecondary,
                source: ReadSource::Fixed(crate::READABLE_SECONDARY_RECOVERY_SOURCE),
                needs_live_episode: true,
                prompt: Some(|| culprit_model::message!("view.secondary_recovery.question")),
            },
            dataset: crate::DatasetFields::ReadableSecondaryRecovery,
            rows: SnapshotRows::Restricted,
        })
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

pub struct RecoverySelection<'a, Focus> {
    pub context: &'a NativeReadContext,
    pub focus: &'a Focus,
    pub observed_at: &'a str,
    pub checked_until: &'a str,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
}

impl<'a, Focus: RecoveryFocus> RecoverySelection<'a, Focus> {
    pub fn bind(self) -> Option<RecoveryWindow<'a, Focus>> {
        let context = self.context;
        let request = self.focus.original_recovery_request(context)?;
        if !context.has_qualified_local_owner()
            || context.database_writable != Some(false)
            || request.database_writable != Some(false)
            || request.key.request.is_none()
            || !self.valid_membership()
        {
            return None;
        }
        ObservationBounds::new(request.observed_at, &context.observed_from)?;
        let capture = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        let bounds = ObservationBounds::new(self.observed_at, self.checked_until)?;
        (capture.contains(self.observed_at) && capture.contains(self.checked_until)).then_some(RecoveryWindow {
            selection: self,
            request,
            bounds,
        })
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

pub struct RecoveryWindow<'a, Focus> {
    selection: RecoverySelection<'a, Focus>,
    request: RecoveryRequest<'a>,
    bounds: ObservationBounds,
}

impl<'a, Focus> RecoveryWindow<'a, Focus> {
    pub fn context(&self) -> &'a NativeReadContext {
        self.selection.context
    }

    pub fn focus(&self) -> &'a Focus {
        self.selection.focus
    }

    pub fn membership(&self) -> FocusedRequestMembership {
        self.selection.membership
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
            self.selection.observed_at,
        ))
    }
}
