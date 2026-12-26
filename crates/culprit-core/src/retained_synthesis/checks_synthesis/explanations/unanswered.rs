//! What there is to say of an incident about a request while no report has explained it.
use super::{DiagnosticEpisode, Explanation, IncidentExplanations, Result, Roster, activity};
use crate::{
    evidence::NativeProjection,
    telemetry::{ActivityObservation, CollectionDescription, SessionNativeContext},
};
use culprit_check_kit::own_signals::{OwnSignal, SeenInPoll, Unexplained};
use culprit_checks::views::unanswered::{Trouble, explain};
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
        let trouble = match own {
            Some(own) => Trouble::Own(own.unanswered(case, Some(SeenInPoll { frame: &frame, request }))?),
            None => Trouble::Condition(episode.signal.request_condition()),
        };
        if owner.id() != culprit_mssql::ID {
            return Ok(match trouble {
                Trouble::Own(words) => words.alone(case),
                Trouble::Condition(_) => Explanation::default(),
            });
        }
        let place = crate::blocking::place_in(&frame, &request.key, owner);
        let answers = self.answers(episode)?;
        explain(
            trouble,
            case,
            &frame,
            &place,
            request,
            ChainReads::from(answers.as_slice()),
            crate::own_policies(&owner.id()).requests.as_ref(),
        )
    }
}
