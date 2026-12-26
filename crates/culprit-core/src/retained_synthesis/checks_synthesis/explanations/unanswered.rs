//! What there is to say of an incident about a request while no report has explained it. The words are the shared
//! checks' and the engine's. This only hands them the poll and the answers.
use super::{DiagnosticEpisode, DiagnosticSignal, Explanation, IncidentExplanations, Result, Roster, activity};
use crate::{
    evidence::NativeProjection,
    telemetry::{ActivityObservation, CollectionDescription, SessionNativeContext},
};
use culprit_check_kit::{
    own_policies::OwnPolicies,
    own_signals::{OwnSignal, SeenInPoll, Unexplained},
};
use culprit_checks::views::unanswered::{Trouble, Unanswered};
use culprit_protocol::activity::ChainReads;

type SeenRequest<'a> = SeenInPoll<'a, SessionNativeContext, crate::blocking::NativeLockEvidence, CollectionDescription>;

impl IncidentExplanations<'_> {
    /// What the poll recorded about the request, and what the engine of its signal knows without a report. `seen` is `None`
    /// if no poll shows the request, or if that poll can't be read any more.
    pub(super) fn unanswered<'p>(
        &self,
        episode: &DiagnosticEpisode,
        seen: Option<(&'p NativeProjection<'p>, &'p ActivityObservation)>,
        roster: &Roster,
    ) -> Result<Explanation> {
        let case = Unexplained { issue: episode.issue.as_ref(), lifecycle: episode.lifecycle };
        let own = episode.signal.of_its_engine();
        let Some((poll, request)) = seen else {
            let words = own.map(|own| own.unanswered(case, None::<SeenRequest<'_>>)).transpose()?;
            return Ok(words.map(|words| words.alone(case)).unwrap_or_default());
        };
        let owner = roster.require(&poll.source().target.engine())?;
        let recorded = activity::recorded(poll)?;
        let frame = recorded.frame()?;
        let seen = SeenInPoll { frame: &frame, request };
        let trouble = match (own, episode.signal.request_condition(), &episode.signal) {
            (Some(own), ..) => Trouble::Own(own.unanswered(case, Some(seen))?),
            (None, Some(condition), _) => Trouble::Condition(condition),
            (None, None, DiagnosticSignal::ClientResultOutput { .. }) => Trouble::Client,
            (None, None, _) => return Ok(Explanation::default()),
        };
        let answers = self.answers(episode)?;
        let answers = ChainReads::from(answers.as_slice());
        let &OwnPolicies { wait_rules, requests, .. } = crate::own_policies(&owner.id());
        Ok(Unanswered { case, profile: owner.spec(), wait_rules, requests }.explain(trouble, &seen, answers))
    }
}
