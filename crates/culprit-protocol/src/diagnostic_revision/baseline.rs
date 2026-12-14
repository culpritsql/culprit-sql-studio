//! Build one diagnostic checkpoint from immutable prior episodes and a batch of native observations.
use super::{
    DiagnosticCommit, DiagnosticReport, DiagnosticRevision, EpisodeHistory, NativeAnswer, OriginalGroups,
    RevisionEpisode, RevisionSignal,
};
use crate::{
    DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticRecoveryProof,
    collector_fleet::DiagnosticAnalysisIssue, diagnostic_scope::DiagnosticScope, invalid_page,
};
use culprit_model::{Result, UtcInstant};
use std::collections::{BTreeMap, BTreeSet};

/// Evidence for an admitted episode that was missing from an observed population.
pub struct Absence {
    pub recovery: Option<DiagnosticRecoveryProof>,
    pub issue: Option<DiagnosticAnalysisIssue>,
}

/// One observation can advance a given episode at most once. Unchanged episodes stay borrowed until publication.
pub struct ObservationBatch<'a, Episode: RevisionEpisode> {
    input: &'a DiagnosticCaptureRef,
    scope: &'a DiagnosticScope<Episode::Source>,
    historical: &'a [Episode],
    analyzed_at: &'a str,
    prior: BTreeMap<&'a str, &'a Episode>,
    active: BTreeMap<String, &'a Episode>,
    observed: BTreeSet<String>,
    revisions: Vec<DiagnosticRevision<Episode, Episode::Intent>>,
}

impl<'a, Episode> ObservationBatch<'a, Episode>
where
    Episode: RevisionEpisode + Clone,
    Episode::Signal: Clone,
    Episode::Source: Clone,
{
    pub fn admit(
        previous: Option<&'a DiagnosticCheckpoint<Episode>>,
        historical: &'a [Episode],
        scope: &'a DiagnosticScope<Episode::Source>,
        input: &'a DiagnosticCaptureRef,
        analyzed_at: &'a str,
    ) -> Result<Self>
    where
        Episode::Signal: 'a,
    {
        DiagnosticCheckpoint::check_observation(previous, &scope.target, input, analyzed_at)?;
        if !scope.is_valid()
            || historical
                .iter()
                .any(|episode| !episode.is_valid() || !episode.history().scope.target.same_resource(&scope.target))
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let mut prior = BTreeMap::new();
        let mut active = BTreeMap::new();
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes).chain(historical) {
            let history = episode.history();
            if prior.insert(history.id.as_str(), episode).is_some()
                || history.lifecycle != DiagnosticLifecycle::Resolved
                    && history.scope.same_scope(scope)
                    && active.insert(history.signal.key()?, episode).is_some()
            {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
        }
        Ok(Self {
            input,
            scope,
            historical,
            analyzed_at,
            prior,
            active,
            observed: BTreeSet::new(),
            revisions: Vec::new(),
        })
    }

    /// Only the admitted scope and a validated signal can select an existing episode.
    pub fn observe(
        &mut self,
        signal: &Episode::Signal,
        at: &UtcInstant,
        reference: &DiagnosticEvidenceRef,
        plan: impl FnOnce(&mut Episode, Option<&Episode>) -> Result<()>,
    ) -> Result<()> {
        let before = self.active.get(&signal.key()?).copied();
        let mut next = self.observed(before, signal, at, reference)?;
        plan(&mut next, before)?;
        self.record(next)
    }

    fn observed(
        &self,
        before: Option<&Episode>,
        signal: &Episode::Signal,
        at: &UtcInstant,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Episode> {
        if !reference.belongs_to(self.input) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        if let Some(before) = before {
            let mut next = before.clone();
            next.history_mut().observe(at, reference)?;
            return Ok(next);
        }
        Episode::from_history(EpisodeHistory::start(self.scope.clone(), signal.clone(), at.clone(), reference.clone())?)
    }

    /// The inventory supplies the recovery proof. A change in the selection policy alone only records uncertainty.
    pub fn review_absences(&mut self, assess: impl Fn(&Episode) -> Option<Absence>) -> Result<()> {
        for episode in self.unobserved() {
            if let Some(absence) = assess(episode) {
                self.mark_absent(episode, absence.recovery, absence.issue)?;
            }
        }
        Ok(())
    }

    fn mark_absent(
        &mut self,
        episode: &Episode,
        recovery: Option<DiagnosticRecoveryProof>,
        issue: Option<DiagnosticAnalysisIssue>,
    ) -> Result<()> {
        let mut next = episode.clone();
        next.history_mut().mark_absent(recovery)?;
        if next.history().lifecycle == DiagnosticLifecycle::Resolved {
            next = next.settle_recovery()?;
        } else if let Some(issue) = issue {
            next.history_mut().issue = Some(issue);
        }
        self.record(next)
    }

    /// Reconcile fragments once per group. Only the exact original scope can settle a missing group.
    pub fn originals<Verdict: Copy + PartialEq, Native: NativeAnswer>(
        mut self,
        groups: &OriginalGroups<Episode::Signal, Verdict>,
        recovered: impl Fn(
            &crate::replication_pressure::ReplicationPressureTrigger<<Episode::Signal as RevisionSignal>::Gauge>,
        ) -> Option<crate::replication_pressure::ReplicationPressurePoint>,
    ) -> Result<DiagnosticCommit<Episode, Episode::Intent>>
    where
        Episode: RevisionEpisode<Report = DiagnosticReport<Verdict, Native>>,
    {
        if groups.input() != self.input {
            return Err(invalid_page());
        }
        let at = groups.observed_at()?;
        groups.check_history(self.historical, self.scope)?;
        for (key, signal, report) in groups.reports() {
            let before = self.active.get(key).copied();
            let mut episode = self.observed(before, signal, at, report.evidence())?;
            episode.history_mut().report = Some(report);
            self.record(episode)?;
        }
        let scope = self.scope;
        self.review_absences(|episode| {
            let history = episode.history();
            (history.signal.original_span().is_some() && history.scope.same_scope(scope))
                .then(|| Absence { recovery: groups.recovery_proof(scope, history, &recovered), issue: None })
        })?;
        self.finish()
    }

    /// The caller decides whether absence is meaningful under the actual native coverage.
    fn unobserved(&self) -> Vec<&'a Episode> {
        self.prior
            .iter()
            .filter_map(|(id, episode)| {
                (!self.observed.contains(*id) && episode.history().lifecycle != DiagnosticLifecycle::Resolved)
                    .then_some(*episode)
            })
            .collect()
    }

    fn record(&mut self, episode: Episode) -> Result<()> {
        let id = episode.history().id.as_str();
        if !self.observed.insert(id.to_owned()) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let before = self.prior.get(id).copied();
        if let Some(revision) = DiagnosticRevision::between(before, episode, self.analyzed_at)? {
            self.revisions.push(revision);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<DiagnosticCommit<Episode, Episode::Intent>> {
        let mut current = self.prior;
        for revision in &self.revisions {
            current.insert(revision.episode.history().id.as_str(), &revision.episode);
        }
        let episodes: Vec<_> =
            current.into_values().filter(|episode| episode.checkpoint_identity().is_some()).cloned().collect();
        DiagnosticCommit::publish(&self.scope.target, self.input, episodes, self.revisions)
    }
}
