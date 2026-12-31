//! One focused capture can revise several eligible episodes. Admission binds the logical
//! checkpoint owner before any decision can alter the retained history.
use super::{DiagnosticCommit, DiagnosticRevision, FocusResult, RevisionEpisode};
use crate::collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity};
use crate::{CollectionTarget, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEvidenceRef, invalid_page};
use culprit_model::Result;

/// Only a positive plan carries a verified focus. Preserve the reason for an unavailable
/// question when binding a native participant into the installed diagnostic roster.
#[derive(Clone, Debug, PartialEq)]
pub enum FocusPlan<Focus> {
    Ready(Box<Focus>),
    Unavailable(DiagnosticAnalysisIssue),
    NotRequired,
}

impl<Focus> From<MissingIdentity> for FocusPlan<Focus> {
    fn from(part: MissingIdentity) -> Self {
        Self::Unavailable(DiagnosticAnalysisIssue::MissingNativeIdentity { part })
    }
}

impl<Focus> FocusPlan<Focus> {
    pub fn bind<Bound>(self, bind: impl FnOnce(Box<Focus>) -> Bound) -> FocusPlan<Bound> {
        match self {
            Self::Ready(focus) => FocusPlan::Ready(Box::new(bind(focus))),
            Self::Unavailable(issue) => FocusPlan::Unavailable(issue),
            Self::NotRequired => FocusPlan::NotRequired,
        }
    }
}

pub trait FocusIntent: serde::Serialize + super::DiagnosticReferences {
    type Episode;
    fn is_valid(&self) -> bool;
    fn target(&self) -> &CollectionTarget;
    fn accepts_episode(&self, episode: &Self::Episode) -> bool;
    fn accepts_outcome(&self, episode: &Self::Episode, outcome: &super::DiagnosticInvestigationOutcome) -> bool;
    fn shared_owner(&self) -> Option<&DiagnosticEvidenceRef>;
    /// The words for what a follow-up found, if only its event says it. The number is unknown if the read didn't see
    /// everything.
    fn finding(&self, found: Option<u32>) -> Option<culprit_model::i18n::Message>;
    /// Public identity only. Native focus and execution authority remain private.
    fn recorded_recipe(&self) -> (&str, u32);
}

pub struct FocusedCheckpoint<'a, Episode: RevisionEpisode> {
    previous: &'a DiagnosticCheckpoint<Episode>,
    input: &'a DiagnosticCaptureRef,
    analyzed_at: &'a str,
    intent: Option<&'a Episode::Intent>,
}

impl<'a, Episode: RevisionEpisode + Clone> FocusedCheckpoint<'a, Episode> {
    pub fn admit(
        previous: &'a DiagnosticCheckpoint<Episode>,
        input: &'a DiagnosticCaptureRef,
        logical_owner: &CollectionTarget,
        analyzed_at: &'a str,
        intent: Option<&'a Episode::Intent>,
    ) -> Result<Self> {
        DiagnosticCheckpoint::check_observation(Some(previous), logical_owner, input, analyzed_at)?;
        Ok(Self { previous, input, analyzed_at, intent })
    }

    pub fn admit_source(
        previous: &'a DiagnosticCheckpoint<Episode>,
        input: &'a DiagnosticCaptureRef,
        source_target: &CollectionTarget,
        source_scope_id: &str,
        analyzed_at: &'a str,
        intent: Option<&'a Episode::Intent>,
        matches_result_source: impl FnOnce(&Episode::Intent) -> bool,
    ) -> Result<Self> {
        if input.source_scope_id != source_scope_id || intent.is_some_and(|intent| !matches_result_source(intent)) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let asked = intent.map(|intent| (intent.target(), intent.shared_owner()));
        let logical_owner =
            whose_incidents(source_target, asked).ok_or_else(|| culprit_model::locate_error!(invalid_page()))?;
        Self::admit(previous, input, logical_owner, analyzed_at, intent)
    }

    pub fn apply<'r, Report>(
        self,
        originals: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
        eligible: impl Fn(&Episode) -> bool,
        analyze: impl Fn(&Episode) -> Result<FocusResult<Report>>,
    ) -> Result<DiagnosticCommit<Episode, Episode::Intent>>
    where
        'a: 'r,
        Episode::Report: From<Report>,
    {
        let mut inputs = originals.into_iter().take(Episode::MAX_INPUTS.saturating_add(1)).collect::<Vec<_>>();
        if inputs.len() > Episode::MAX_INPUTS {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if let Some(owner) = self.intent.and_then(FocusIntent::shared_owner) {
            inputs.push(owner);
        }
        let mut revisions = Vec::new();
        let mut episodes = Vec::with_capacity(self.previous.episodes.len());
        for before in &self.previous.episodes {
            let mut next = before.clone();
            if !eligible(before) || self.intent.is_some_and(|intent| !intent.accepts_episode(before)) {
                episodes.push(next);
                continue;
            }
            analyze(before)?.install(next.history_mut());
            let Some(revision) = DiagnosticRevision::with_inputs(Some(before), next, self.analyzed_at, &inputs)? else {
                episodes.push(before.clone());
                continue;
            };
            // The revision has validated the successor independently of retention.
            if revision.episode.checkpoint_identity().is_some() {
                episodes.push(revision.episode.clone());
            }
            revisions.push(revision);
        }
        let DiagnosticCheckpoint { target, watches, ended, recorded, .. } = self.previous.clone();
        DiagnosticCommit::publish(&target, self.input, watches, ended, recorded, episodes, revisions)
    }
}

/// Whose incidents an answer can change: those of the database or the whole server that gave it. A server can also be asked
/// about the incident of one of its databases. Then the question names the row that allowed that.
fn whose_incidents<'t>(
    answered: &'t CollectionTarget,
    asked: Option<(&'t CollectionTarget, Option<&DiagnosticEvidenceRef>)>,
) -> Option<&'t CollectionTarget> {
    let (asked_for, allowed_by) = match (answered, asked) {
        (CollectionTarget::ConfiguredConnection(_), _) => return None,
        (_, None) => return Some(answered),
        (_, Some(asked)) => asked,
    };
    let is_allowed = matches!(answered, CollectionTarget::Shared(_)) && allowed_by.is_some();
    (is_allowed || asked_for.same_resource(answered)).then_some(asked_for)
}

#[cfg(test)]
mod tests;
