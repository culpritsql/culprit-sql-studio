//! SQL fetched for participants of one recorded wait. The original poll alone says who waited for whom.
mod declared;
pub use declared::ChainStatements;

use super::validate_blocking_focus;
use crate::activity::reads::held::blocking::RecordedWork;
use crate::request_work::asked_texts::AskedTexts;
use crate::rights;
use culprit_model::{
    ObservationBounds, Result, StateSourceCoverage,
    coverage::{SourceFailure, SourcePart, WhyPartial},
};
use culprit_protocol::{
    CollectionStop, DiagnosticCaptureRef, NativeReadContext, StateSnapshotDescription,
    activity::{
        ActivityFrameEvidence, ActivityLock, ActivityRequestFocus, AnswerPart, AskedChain, ChainAnswers, ChainMember,
        ChainRead, RequestPoint, RequestSession,
    },
    collector_fleet::DiagnosticAnalysisIssue,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const SOURCE: &str = "mssql-blocking-statements";

pub(crate) fn accepts_focus<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
) -> bool {
    focus.target.database().is_some()
        && validate_blocking_focus(
            focus.is_blocking_focus(),
            &focus.source,
            &focus.target,
            focus.original.has_session_generation_authority_for_profile(&culprit_mssql_portable::PROFILE),
            focus.database_writable,
            &focus.partition,
        )
        .is_ok()
}

pub(crate) fn accepts<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    chain: &AskedChain,
) -> bool {
    accepts_focus(focus) && focus.accepts_chain(chain)
}

/// A refused lookup names its right. Without it, the gap would look like texts that the server no longer has.
fn coverage(said: &ChainAnswers) -> StateSourceCoverage {
    let refused = said.refused_statements().map(|code| SourceFailure::coded(code, rights::ONE_RUN.named));
    let why = (said.has_gaps() && refused.is_none()).then_some(SourcePart::Because(WhyPartial::LeftOut));
    StateSourceCoverage::observed(SOURCE.into(), 0, !said.has_gaps()).with_part(why).with_failure(refused)
}

/// Decide only after the poll has named the whole chain. A client batch on either side is worth saving.
pub(crate) fn can_read_any<N: RequestSession, L: ActivityLock>(
    focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    chain: &AskedChain,
) -> bool {
    let waiter = ChainMember::of(&focus.original);
    std::iter::once(&waiter)
        .chain(&chain.members)
        .filter_map(|member| RecordedWork::in_chain(member, chain))
        .any(|work| work.can_read_client_text())
}

/// The host checks the chain selection. Here every identity, including unnamed and skipped work,
/// must be exactly what the original poll recorded.
pub(crate) fn poll_named<N: RequestSession, L: ActivityLock, Source: culprit_protocol::activity::ActivityFocusSource>(
    chain: &AskedChain,
    poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
) -> bool
where
    RequestPoint<N, L>: Clone + PartialEq,
{
    chain
        .members
        .iter()
        .all(|member| poll.established_row(&member.key).is_some_and(|(row, _)| ChainMember::of(row) == *member))
}

/// The read has no activity rows of its own. Its answers belong to the requests of the earlier poll.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct BlockingStatements<Row> {
    pub focus: ActivityRequestFocus<Row>,
    pub asked: AskedChain,
    pub observed_from: String,
    pub observed_until: String,
    pub statements: ChainAnswers,
}

impl<N: RequestSession, L: ActivityLock> BlockingStatements<RequestPoint<N, L>> {
    pub fn bind(
        focus: ActivityRequestFocus<RequestPoint<N, L>>,
        chain: &AskedChain,
        context: &NativeReadContext,
        texts: AskedTexts,
    ) -> Result<Self> {
        if !accepts(&focus, chain) || !focus.matches_original_scope(context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let statements = focus.take_answers(chain, texts.answers, texts.missing);
        let result = Self {
            focus,
            asked: chain.clone(),
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            statements,
        };
        if !result.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(result)
    }

    pub(crate) fn is_valid(&self) -> bool {
        accepts(&self.focus, &self.asked)
            && self.focus.is_answered_by(&self.asked, &self.statements)
            && ObservationBounds::new(&self.focus.original_observed_at, &self.observed_from).is_some()
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.statements.is_valid()
            && self.statements.missing.iter().all(|part| part.part == AnswerPart::Statements)
            && self.statements.answers.iter().all(|answer| {
                answer.held.is_none()
                    && answer.lock.is_none()
                    && answer.waited_for.is_none()
                    && answer.object_lookup.is_none()
            })
    }

    /// Every returned handle must be one that the poll actually showed, even when reloading a saved answer.
    pub(crate) fn matches_poll<Source: culprit_protocol::activity::ActivityFocusSource>(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        self.is_valid() && self.focus.matches_frame(poll) && poll_named(&self.asked, poll)
    }

    pub fn coverage(&self) -> StateSourceCoverage {
        coverage(&self.statements)
    }

    pub(crate) fn matches_snapshot<D>(&self, snapshot: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && snapshot.records == 0
            && snapshot.observed_from == self.observed_from
            && snapshot.observed_until == self.observed_until
            && matches!(snapshot.sources.as_slice(), [source] if source.source == SOURCE && source.records == 0
                && source.complete_scope == self.coverage().complete_scope)
    }

    pub(crate) fn read<'a>(&'a self, capture: &'a DiagnosticCaptureRef) -> ChainRead<'a, RequestPoint<N, L>> {
        ChainRead {
            said: &self.statements,
            focus: &self.focus,
            saw_the_chain: false,
            rows: Vec::new(),
            read_at: &self.observed_until,
            capture,
        }
    }

    /// Missing text says nothing about whether the original wait has ended.
    pub(crate) fn issue(&self) -> Option<DiagnosticAnalysisIssue> {
        if self.statements.ran_out_of_time() {
            return Some(DiagnosticAnalysisIssue::not_in_time());
        }
        if let Some(code) = self.statements.refused_statements() {
            return Some(DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped: None });
        }
        (!self.statements.answers.iter().any(|answer| answer.has_text()))
            .then_some(DiagnosticAnalysisIssue::EvidenceUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{ErrorCode, SourceState};
    use culprit_protocol::activity::{MissingPart, MissingReason};

    fn without_texts(reason: MissingReason) -> StateSourceCoverage {
        let missing = vec![MissingPart { part: AnswerPart::Statements, reason }];
        coverage(&ChainAnswers { missing, ..ChainAnswers::default() })
    }

    #[test]
    fn only_a_refused_lookup_names_the_right() {
        let refused = without_texts(MissingReason::Refused { code: ErrorCode::PermissionDenied });
        assert!(refused.is_valid());
        assert_eq!(
            (refused.state, refused.failure()),
            (SourceState::Partial, Some(SourceFailure::missing(rights::ONE_RUN.named)))
        );
        let late = without_texts(MissingReason::NotInTime);
        assert_eq!((late.state, late.failure()), (SourceState::Partial, None));
        // Texts that got no room are a reason of their own. Next to a missing right they would only hide it.
        let reasons = [refused, late, coverage(&ChainAnswers::default())].map(|source| source.why_partial);
        assert_eq!(reasons, [None, Some(WhyPartial::LeftOut), None]);
    }
}
