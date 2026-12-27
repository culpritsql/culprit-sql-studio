//! A later execution-grant point can explain a retained request, never absence of that request or its cause.
use super::{
    ExecutionGrantObservation,
    focus::{GrantPoint, GrantRole, GrantRoster},
    receipts::RecordedGrant,
};
use crate::{
    request_work::{
        asked_texts::{self, AskedTexts},
        participant::{MssqlRequestFocus, RequestObservation},
    },
    source_read::named_statement::NamedStatement,
};
use culprit_model::{NativeIdentity, ObservationBounds};
use culprit_mssql_portable::reports::focus::{FocusSourceState, RequestMemoryMembership};
use culprit_protocol::activity::{
    ActivityLock, ActivityRequestFocus, AskedChain, ChainAnswers, ChainRead, RequestPoint, RequestSession,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, StateSnapshotDescription};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ActivityRequestMemoryFocusResult<Row> {
    pub focus: ActivityRequestFocus<Row>,
    pub observed_from: String,
    pub observed_until: String,
    pub source: FocusSourceState,
    pub membership: RequestMemoryMembership,
    /// Exact original native grant; other rows cannot replace the retained activity participant.
    pub subject: Option<NativeIdentity>,
    /// Resource reported by that subject in this read. A missing/masked identity cannot qualify peers.
    pub resource: Option<NativeIdentity>,
    /// How many others have or await memory of the same resource. The rows name them, because a long queue has no room in
    /// the file that describes the capture.
    pub peers: u32,
    /// What the server said about those who had or awaited memory in the poll, also if they have ended. `None` if nobody
    /// asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub others: Option<ChainAnswers>,
}

impl<N: RequestSession, L: ActivityLock> ActivityRequestMemoryFocusResult<RequestPoint<N, L>> {
    /// The same with what everybody ran whom the question names.
    pub fn with_texts(mut self, texts: Option<AskedTexts>, others: Option<&AskedChain>) -> Self {
        self.others = AskedTexts::said(texts, &self.focus, others);
        self
    }

    /// Whether it says something about exactly those whom the question named.
    pub fn answers(&self, others: Option<&AskedChain>) -> bool {
        asked_texts::is_answer_about(&self.focus, others, self.others.as_ref())
    }

    /// What it brought back of the statements, as a follow-up about a lock does.
    pub fn read<'f>(&'f self, capture: &'f DiagnosticCaptureRef) -> Option<ChainRead<'f, RequestPoint<N, L>>> {
        asked_texts::read(self.others.as_ref(), &self.focus, &self.observed_until, capture)
    }

    fn roster(&self) -> GrantRoster<'_> {
        GrantRoster { subject: self.subject.as_ref(), resource: self.resource.as_ref(), peers: self.peers }
    }

    pub fn point(&self) -> Option<GrantPoint<'_>> {
        if !self.focus.is_request_memory_focus()
            || self.source == FocusSourceState::Matched
                && ObservationBounds::new(&self.focus.original_observed_at, &self.observed_from).is_none()
            || self.source != FocusSourceState::Matched && self.membership != RequestMemoryMembership::Unverified
            || (self.membership == RequestMemoryMembership::Observed) != self.subject.is_some()
        {
            return None;
        }
        GrantPoint::new(self.focus.request_origin(), &self.observed_from, &self.observed_until, Some(self.roster()))
    }

    pub fn is_valid(&self) -> bool {
        self.point().is_some() && self.others.as_ref().is_none_or(ChainAnswers::is_valid)
    }

    fn role<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> Option<GrantRole> {
        self.point()?.member(row)
    }

    pub fn is_subject<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row) == Some(GrantRole::Subject)
    }

    pub fn is_peer<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row) == Some(GrantRole::Peer)
    }

    pub fn accepts_observation<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> bool {
        self.role(row).is_some()
    }

    /// Whether the rows of this answer still name these statements, with this one about the request of the question.
    pub(crate) fn names<Request: RequestObservation>(
        &self,
        observation: &DiagnosticEvidenceRef,
        statements: &[NamedStatement],
        rows: &[RecordedGrant<'_, Request>],
    ) -> bool {
        let found = self.point().and_then(|point| point.receipts(rows).ok().flatten());
        found.is_some_and(|found| found.subject() == observation && found.statements() == statements)
    }

    /// Full native input closure; partial archive reads remain partial and cannot settle incident analysis.
    pub fn matches_observations<'a, Request: RequestObservation + 'a>(
        &self,
        rows: impl IntoIterator<Item = &'a ExecutionGrantObservation<Request>>,
    ) -> bool {
        self.point().is_some_and(|point| point.subject_index(rows).is_ok())
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && snapshot.records as usize
                == self.peers as usize + usize::from(self.membership == RequestMemoryMembership::Observed)
            && snapshot.observed_from == self.observed_from
            && snapshot.observed_until == self.observed_until
    }
}
