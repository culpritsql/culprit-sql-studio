//! Build one diagnostic checkpoint from immutable prior episodes and a batch of native observations.
use super::{
    DiagnosticCommit, DiagnosticReport, DiagnosticRevision, EarlierIncident, EndedStatement, EpisodeHistory,
    FailedWork, GroupReport, HistoryOf, Miss, MomentTime, NativeAnswer, Often, OriginalGroups, Recorded, Recurrence,
    RevisionEpisode, RevisionSignal, Seldom, StatementRecurrence, history::episode_id, moments, recorded::Parted,
    recurrence, runs::Runs,
};
use crate::{
    DiagnosisRefusal, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEvidenceRef,
    DiagnosticLifecycle, DiagnosticRecoveryProof, MAX_DIAGNOSTIC_EPISODES,
    blocking::{CaseLink, EndedCase, PollWatch, PollWatches, RecordedCrowd, SampledWait, WaitCrowd},
    collector_diagnostics::may_go,
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_capture::fits_checkpoint,
    diagnostic_scope::DiagnosticScope,
    invalid_page,
};
use culprit_model::{Result, UtcInstant, workload::family::StatementId};
use std::collections::{BTreeMap, BTreeSet};

/// Evidence for an admitted episode that was missing from an observed population.
pub struct Absence {
    pub miss: Miss,
    /// If the trouble is over, why the open question about it can't be answered any more.
    pub issue: Option<DiagnosticAnalysisIssue>,
}

/// One observation can advance a given episode at most once. Unchanged episodes stay borrowed until publication.
pub struct ObservationBatch<'a, Episode: RevisionEpisode> {
    input: &'a DiagnosticCaptureRef,
    scope: &'a DiagnosticScope<Episode::Source>,
    historical: &'a [Episode],
    /// The server's clock when the sample was taken.
    at: &'a UtcInstant,
    analyzed_at: &'a str,
    prior: BTreeMap<&'a str, &'a Episode>,
    active: BTreeMap<String, &'a Episode>,
    /// The moments of this scope that an earlier read brought. The same one can be in every read of a server's history.
    happened: BTreeMap<String, &'a Episode>,
    observed: BTreeSet<String>,
    /// So many incidents can't make room for others any more.
    staying: usize,
    /// What the polls of each server left. Other evidence leaves it as it was.
    watches: PollWatches,
    /// What this observation leaves, if it is a poll.
    watch: Option<PollWatch>,
    /// The statements whose incident ended last, the newest at the end.
    ended: Vec<EndedStatement>,
    /// What the reads that only a schedule makes leave to the next ones.
    recorded: Parted,
    revisions: Vec<DiagnosticRevision<Episode, Episode::Intent>>,
    /// One for each incident that didn't take its step.
    refusals: Vec<DiagnosisRefusal>,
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
        at: &'a UtcInstant,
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
        let (mut active, mut happened) = (BTreeMap::new(), BTreeMap::new());
        for episode in previous.into_iter().flat_map(|checkpoint| &checkpoint.episodes).chain(historical) {
            let history = episode.history();
            if prior.insert(history.id.as_str(), episode).is_some() {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            if history.lifecycle == DiagnosticLifecycle::Happened {
                if history.is_known_in(scope) {
                    let known: &mut &'a Episode = happened.entry(history.signal.key()?).or_insert(episode);
                    // The older one of two stays here as long as a question about it is open.
                    if history.happened_after(known.history()) == Some(true) {
                        *known = episode;
                    }
                }
            } else if !history.lifecycle.has_ended()
                && history.is_known_in(scope)
                && active.insert(history.signal.key()?, episode).is_some()
            {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
        }
        let recorded = previous.map(|checkpoint| checkpoint.recorded.clone()).unwrap_or_default();
        Ok(Self {
            input,
            scope,
            historical,
            at,
            analyzed_at,
            prior,
            active,
            happened,
            observed: BTreeSet::new(),
            staying: previous.map_or(0, |checkpoint| checkpoint.episodes.iter().filter(|one| !may_go(*one)).count()),
            watch: None,
            watches: previous.map(|checkpoint| checkpoint.watches.clone()).unwrap_or_default(),
            ended: previous.map(|checkpoint| checkpoint.ended.clone()).unwrap_or_default(),
            recorded: Recorded::parted(recorded),
            revisions: Vec::new(),
            refusals: Vec::new(),
        })
    }

    /// The observation is a poll, and `watch` is what the polls have covered with it.
    pub fn watched(mut self, watch: PollWatch) -> Self {
        self.watch = Some(watch);
        self
    }

    /// These don't go on, whatever this poll shows: it is of another run of the server, or it may be of one and they are
    /// about something that the next run has as well.
    pub fn without(mut self, has_ended: impl Fn(&Episode) -> bool) -> Self {
        self.active.retain(|_, episode| !has_ended(episode));
        self
    }

    fn found(&self, episode: &Episode) -> Episode {
        let mut next = episode.clone();
        next.history_mut().find_in(self.scope);
        next
    }

    /// The incidents of this scope that haven't ended.
    pub fn ongoing(&self) -> impl Iterator<Item = &'a Episode> + '_ {
        self.active.values().copied()
    }

    /// The open incidents of the other histories of this database.
    pub fn ongoing_beside(&self) -> impl Iterator<Item = &'a Episode> + '_ {
        let is_open = |history: &HistoryOf<Episode>| !history.lifecycle.has_ended();
        self.prior.values().copied().filter(move |episode| {
            let history = episode.history();
            is_open(history) && history.scope.is_beside(self.scope)
        })
    }

    /// The incidents of this scope that ended with quiet hours a short time ago.
    pub fn paused(&self) -> impl Iterator<Item = &'a Episode> + '_ {
        let is_paused =
            |history: &HistoryOf<Episode>| history.scope.same_scope(self.scope) && history.quiet_hours().is_some();
        self.prior.values().copied().filter(move |episode| is_paused(episode.history()))
    }

    /// The last incident of a statement of this scope that is over.
    pub fn ended(&self, statement: &StatementId) -> Result<Option<&EndedStatement>> {
        let scope = self.scope.key()?;
        Ok(self.ended.iter().rev().find(|ended| ended.scope == scope && ended.statement == *statement))
    }

    /// The last incident about this trouble that ended without a proof. Whoever reads the new one sees that it's the
    /// same.
    fn ended_unproven(&self, signal: &Episode::Signal) -> Option<EarlierIncident> {
        let ended = self.prior.values().map(|episode| episode.history()).filter_map(|history| {
            let earlier = history.as_earlier(self.at)?;
            (history.is_known_in(self.scope) && history.signal.is_same_trouble(signal)).then_some(earlier)
        });
        ended.max_by(|one, other| one.ended_at.cmp(&other.ended_at))
    }

    pub fn is_ongoing(&self, signal: &Episode::Signal) -> bool {
        signal.key().is_ok_and(|key| self.active.contains_key(&key))
    }

    /// Only the admitted scope and a validated signal can select an existing episode. False if the incident has nothing of
    /// this observation: its last one is later, or it was refused.
    pub fn observe(
        &mut self,
        signal: &Episode::Signal,
        reference: &DiagnosticEvidenceRef,
        plan: impl FnOnce(&mut Episode, Option<&Episode>) -> Result<()>,
    ) -> Result<bool> {
        let before = self.active.get(&signal.key()?).copied();
        let id = self.incident_of(before, signal, reference)?;
        if before.is_some_and(|episode| episode.history().was_seen_after(self.at)) {
            return Ok(false);
        }
        let next = self.observed(before, signal, reference).and_then(|mut next| {
            plan(&mut next, before)?;
            Ok(next)
        });
        Ok(self.follow(id, signal, next))
    }

    /// A step that breaks a rule costs only its own incident. The others of this input open, go on and end, and this one
    /// stays as it was. It counts as observed, because nothing says that it's over. The same goes for one for which
    /// there is no room, whatever the others need: only their number is known here.
    fn follow(&mut self, id: String, signal: &Episode::Signal, next: Result<Episode>) -> bool {
        let needs_a_place = self.prior.get(id.as_str()).is_none_or(|before| may_go(*before));
        let refusal = if needs_a_place && self.staying >= MAX_DIAGNOSTIC_EPISODES {
            DiagnosisRefusal::NoRoom { incident: id.clone(), opened_by: signal.opened_by().to_owned() }
        } else {
            let Err(error) = next.and_then(|next| self.record(next)) else {
                self.staying += usize::from(needs_a_place);
                return true;
            };
            DiagnosisRefusal::unfollowed(id.clone(), signal.opened_by(), &error)
        };
        self.observed.insert(id);
        self.refusals.push(refusal);
        false
    }

    /// The incident that this row opens or goes on with. A row of another capture is a mistake of the caller.
    fn incident_of(
        &self,
        before: Option<&Episode>,
        signal: &Episode::Signal,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<String> {
        if !reference.belongs_to(self.input) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        before.map_or_else(|| episode_id(self.scope, signal, reference), |before| Ok(before.history().id.clone()))
    }

    /// An incident of [`paused`](Self::paused) goes on. `resumed` is when the hour of this observation started.
    pub fn come_back(
        &mut self,
        paused: &Episode,
        resumed: &UtcInstant,
        reference: &DiagnosticEvidenceRef,
        plan: impl FnOnce(&mut Episode) -> Result<()>,
    ) -> Result<()> {
        let id = self.incident_of(Some(paused), &paused.history().signal, reference)?;
        let mut next = paused.clone();
        let step = next.history_mut().come_back(resumed, self.at, reference).and_then(|()| plan(&mut next));
        self.follow(id, &paused.history().signal, step.map(|()| next));
        Ok(())
    }

    /// This input says something new about an incident without having seen it again.
    pub fn amend(&mut self, episode: &Episode, change: impl FnOnce(&mut Episode)) {
        let mut next = episode.clone();
        change(&mut next);
        self.follow(episode.history().id.clone(), &episode.history().signal, Ok(next));
    }

    /// This input still shows the trouble. The server has an open incident about it by now, which speaks for both.
    pub fn goes_on_at_the_server(&mut self, episode: &Episode, other: CaseLink) {
        let (capture, observed_at) = (self.input.clone(), self.at.clone());
        self.goes_on_in(episode, other, DiagnosticRecoveryProof::GoesOnAtTheServer { capture, observed_at });
    }

    /// This input shows that an incident is about the same as another one, which speaks for both from now on.
    pub fn goes_on_in(&mut self, episode: &Episode, other: CaseLink, proof: DiagnosticRecoveryProof) {
        let mut joined = self.found(episode);
        joined.history_mut().goes_on_in = Some(other);
        joined.history_mut().stop_asking_in_general(&DiagnosticAnalysisIssue::AskedByAnother);
        let next = self.absent(joined, Absence { miss: Miss::Over(proof), issue: None }, |_, _| false);
        self.follow(episode.history().id.clone(), &episode.history().signal, next);
    }

    fn observed(
        &self,
        before: Option<&Episode>,
        signal: &Episode::Signal,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Episode> {
        if let Some(before) = before {
            let mut next = self.found(before);
            next.history_mut().goes_on_at(self.scope, self.at, reference);
            next.history_mut().observe(self.at, reference)?;
            return Ok(next);
        }
        let mut history =
            EpisodeHistory::start(self.scope.clone(), signal.clone(), self.at.clone(), reference.clone())?;
        if let Some(statement) = signal.statement()
            && let Some(earlier) = self.ended(statement)?
        {
            let returned = StatementRecurrence { earlier: Some(earlier.clone()), ..Default::default() };
            history.recurrence = Some(Recurrence::Statement(returned));
        }
        history.earlier = self.ended_unproven(signal);
        Episode::from_history(history)
    }

    /// The inventory supplies the recovery proof. A change in the selection policy alone only records uncertainty.
    /// `is_long` says whether reads have missed a trouble for so long that nobody waits for its end any more.
    pub fn review_absences(
        &mut self,
        is_long: impl Fn(&UtcInstant, &UtcInstant) -> bool,
        assess: impl Fn(&Episode) -> Option<Absence>,
    ) {
        let refused = self.clock_went_back();
        for episode in self.unobserved() {
            if let Some(Absence { miss, issue }) = assess(episode) {
                let found = self.found(episode);
                let (miss, issue) = match miss {
                    Miss::Over(proof) if !refused && episode.history().is_ended_by(&proof, self.at) => {
                        (Miss::Over(proof), issue)
                    }
                    // Without its proof, the request may still be there, so the reason that came with it doesn't hold.
                    Miss::Over(_) => (Miss::Open, None),
                    // Its time is before the trouble was last seen.
                    Miss::Unseen(_) if refused => (Miss::Open, issue),
                    miss => (miss, issue),
                };
                let history = episode.history();
                let next = self.absent(found, Absence { miss, issue }, &is_long);
                self.follow(history.id.clone(), &history.signal, next);
            }
        }
    }

    fn absent(
        &self,
        mut next: Episode,
        Absence { miss, issue }: Absence,
        is_long: impl Fn(&UtcInstant, &UtcInstant) -> bool,
    ) -> Result<Episode> {
        next.history_mut().mark_absent(miss, self.at, is_long)?;
        if next.history().lifecycle == DiagnosticLifecycle::Resolved {
            next = next.settle_recovery()?;
            if issue.is_some() {
                next.history_mut().analysis = DiagnosticAnalysisStatus::Unresolved;
                next.history_mut().issue = issue;
            }
        } else if let Some(issue) = issue
            && let Some(reason) = next.history().analysis.reason_after_poll(next.history().issue.as_ref(), issue)
        {
            next.history_mut().issue = Some(reason);
        }
        Ok(next)
    }

    /// Reconcile fragments once per group. Only the exact original scope can settle a missing group.
    ///
    /// `case_of` finds the case of the polls that already speaks for all waits of a group. A second one for them would say less.
    /// `is_long` is the same as in [`Self::review_absences`].
    pub fn originals<Verdict: Copy + PartialEq, Native: NativeAnswer>(
        mut self,
        groups: &OriginalGroups<Episode::Signal, Verdict>,
        recovered: impl Fn(
            &crate::replication_pressure::ReplicationPressureTrigger<<Episode::Signal as RevisionSignal>::Gauge>,
        ) -> Option<crate::replication_pressure::ReplicationPressurePoint>,
        case_of: impl Fn(&PollWatch, &[Option<SampledWait>]) -> Option<CaseLink>,
        is_long: impl Fn(&UtcInstant, &UtcInstant) -> bool,
    ) -> Result<DiagnosticCommit<Episode, Episode::Intent>>
    where
        Episode: RevisionEpisode<Report = DiagnosticReport<Verdict, Native>>,
    {
        if groups.input() != self.input {
            return Err(invalid_page());
        }
        groups.check_history(self.historical, self.scope)?;
        for group in groups.reports() {
            let GroupReport { key, signal, opens_a_case, at_the_server, often, sampled, moments, read_back_to, report } =
                group;
            if signal.is_moment() {
                let went_well = groups.work(key).map_or(&[][..], |work| &work.went_well);
                let runs = Runs { failed: moments, went_well };
                self.happen(key, signal, (opens_a_case, often), (runs, read_back_to), report)?;
                continue;
            }
            let before = self.active.get(key).copied();
            if let Some((episode, other)) = before.zip(at_the_server) {
                self.goes_on_at_the_server(episode, other.clone());
                continue;
            }
            let watch = self.watch.as_ref().or_else(|| self.watches.of(self.scope));
            let case = watch.and_then(|watch| case_of(watch, sampled));
            let opens = opens_its_own(opens_a_case, case.as_ref());
            if before.map_or(!opens, |episode| episode.history().was_seen_after(self.at)) {
                continue;
            }
            let id = self.incident_of(before, signal, report.evidence())?;
            let next = self.observed(before, signal, report.evidence()).map(|mut episode| {
                let history = episode.history_mut();
                history.report = Some(report);
                history.goes_on_in = case.or(history.goes_on_in.take());
                episode
            });
            self.follow(id, signal, next);
        }
        let scope = self.scope;
        self.review_absences(is_long, |episode| {
            let history = episode.history();
            history.signal.original_span()?;
            let ended = groups.new_process_proof(scope, history).map(Miss::Over);
            let miss = ended.or_else(|| history.is_known_in(scope).then(|| groups.miss(scope, history, &recovered)))?;
            Some(Absence { miss, issue: None })
        });
        let records = scope.records_key()?;
        for (work, listed_in, failed) in groups.failed_work() {
            let (scope, work, listed_in) = (records.clone(), work.to_owned(), listed_in.to_owned());
            let (failed, read_at) = (failed.clone(), self.at.clone());
            FailedWork::fail(
                &mut self.recorded.failed,
                FailedWork { scope, work, listed_in, failed, went_well: None, read_at },
            );
        }
        let has_all_of = |source: &str| groups.has_all_of(source);
        FailedWork::follow(&mut self.recorded.failed, &records, self.at, has_all_of, |work| groups.work(work));
        Seldom::follow(&mut self.recorded.seldom, self.at);
        let (scope, at) = (scope.key()?, self.at);
        let crowds = groups.crowds().map(|(source, key)| RecordedCrowd {
            scope: scope.clone(),
            source: source.into(),
            crowd: WaitCrowd { trouble: key.into(), at: at.clone() },
        });
        RecordedCrowd::remember(&mut self.recorded.crowds, &scope, |source| groups.has_all_of(source), crowds);
        self.finish()
    }

    /// A read shows when something happened. The times that are already known say nothing new about it.
    fn happen<Verdict: Copy + PartialEq, Native: NativeAnswer>(
        &mut self,
        key: &str,
        signal: &Episode::Signal,
        (opens_a_case, often): (bool, Option<Often>),
        (runs, read_back_to): (Runs<'_>, Option<&MomentTime>),
        report: DiagnosticReport<Verdict, Native>,
    ) -> Result<()>
    where
        Episode: RevisionEpisode<Report = DiagnosticReport<Verdict, Native>>,
    {
        // A read can bring only what is new in the log.
        let records = self.scope.records_key()?;
        let (failed, may_lack_some) = match often {
            Some(_) => Seldom::joined(&self.recorded.seldom, &records, key, runs.failed),
            None => (runs.failed.to_vec(), true),
        };
        let runs = Runs { failed: &failed, ..runs };
        let before = self.happened.get(key).copied();
        let known = before.and_then(|episode| episode.history().moments.as_ref());
        let later = known.map_or(runs.failed, |known| known.later(runs.failed));
        let after_success = match known {
            Some(known) if signal.failed_run().is_some() => {
                let repaired = FailedWork::repaired(&self.recorded.failed, &records, key, &known.last);
                runs.fail_after_a_success(&known.last, repaired, later)
            }
            _ => Some(false),
        };
        let same = before
            .filter(|episode| after_success != Some(true) && episode.history().can_happen_again(self.scope, self.at));
        let later = if same.is_some() { later } else { moments::news(later, signal.old_moment(), self.at) };
        // What an earlier incident has already counted opens no second one.
        if later.is_empty() || same.is_none() && !opens_a_case {
            return Ok(());
        }
        if let Some(often) = often {
            if same.is_none() && !often.is_reached_by(later) {
                let (moments, read_at) = (later.to_vec(), self.at.clone());
                let seldom = Seldom { scope: records, trouble: key.to_owned(), moments, read_at };
                Seldom::remember(&mut self.recorded.seldom, often, seldom);
                return Ok(());
            }
            Seldom::forget(&mut self.recorded.seldom, &records, key);
        }
        // A log that still shows one that was known, or one that is old, was read back far enough.
        let missing_before = read_back_to.filter(|_| may_lack_some && later.len() == runs.failed.len());
        let id = self.incident_of(same, signal, report.evidence())?;
        let next = match same {
            Some(same) => {
                let mut next = same.clone();
                let further = (later, after_success.is_none());
                next.history_mut().happen_again(further, self.at, report.evidence()).map(|()| next)
            }
            None => {
                EpisodeHistory::start(self.scope.clone(), signal.clone(), self.at.clone(), report.evidence().clone())
                    .and_then(|history| {
                        Episode::from_history(history.with_moments(later, before.map(Episode::history)))
                    })
            }
        };
        let next = next.map(|mut episode| {
            let history = episode.history_mut();
            history.report = Some(report);
            if let Some(since) = missing_before {
                history.may_have_happened_before(since);
            }
            episode
        });
        self.follow(id, signal, next);
        Ok(())
    }

    /// The caller decides whether absence is meaningful under the actual native coverage.
    fn unobserved(&self) -> Vec<&'a Episode> {
        self.prior
            .iter()
            .filter_map(|(id, episode)| {
                (!self.observed.contains(*id) && !episode.history().lifecycle.has_ended()).then_some(*episode)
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
            let episode = &revision.episode;
            if episode.checkpoint_identity().is_some() && !fits_checkpoint(&self.scope.target, self.input, episode) {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            self.revisions.push(revision);
        }
        Ok(())
    }

    /// The first sample after the clock went back only makes the ongoing incidents uncertain that have a later time. The
    /// samples after it are diagnosed again. These incidents then end when they are gone, and go on when the clock has
    /// caught up.
    pub fn clock_went_back(&self) -> bool {
        self.active.values().any(|episode| {
            let history = episode.history();
            history.lifecycle == DiagnosticLifecycle::Active && history.was_seen_after(self.at)
        })
    }

    pub fn finish(mut self) -> Result<DiagnosticCommit<Episode, Episode::Intent>> {
        let clock_went_back = self.clock_went_back();
        let mut refusals = self.refusals;
        if clock_went_back {
            refusals.push(DiagnosisRefusal::ClockWentBack);
            let (at, prior) = (self.at, &self.prior);
            self.revisions.retain(|revision| {
                prior
                    .get(revision.episode.history().id.as_str())
                    .is_some_and(|before| before.history().was_seen_after(at))
            });
        }
        for revision in &self.revisions {
            let history = revision.episode.history();
            if history.lifecycle != DiagnosticLifecycle::Resolved {
                continue;
            }
            let watch = self.watch.as_mut().or_else(|| self.watches.of_mut(self.scope));
            if let Some((watch, seen)) = watch.zip(history.seen_waits()) {
                watch.remember(EndedCase {
                    id: history.id.clone(),
                    waited_for: seen.waited_for.clone(),
                    last_seen_at: history.last_seen_at.clone(),
                });
            }
            if let Some(statement) = history.signal.statement() {
                let ended = EndedStatement {
                    id: history.id.clone(),
                    scope: history.scope.key()?,
                    statement: statement.clone(),
                    last_seen_at: history.last_seen_at.clone(),
                };
                recurrence::remember(&mut self.ended, ended);
            }
        }
        if self.watch.is_some_and(|watch| self.watches.keep(watch)) {
            refusals.push(DiagnosisRefusal::ServerForgotten);
        }
        let mut current = self.prior;
        for revision in &self.revisions {
            current.insert(revision.episode.history().id.as_str(), &revision.episode);
        }
        let at = self.at;
        let stays =
            |episode: &&Episode| episode.checkpoint_identity().is_some() && !episode.history().is_over_for_good(at);
        let episodes: Vec<_> = current.into_values().filter(stays).cloned().collect();
        let commit = DiagnosticCommit::publish(
            &self.scope.target,
            self.input,
            self.watches,
            self.ended,
            Recorded::joined(self.recorded),
            episodes,
            self.revisions,
        )?;
        Ok(DiagnosticCommit { refusals, ..commit })
    }
}

/// A wait that an incident of the polls already follows gets no second one, however long it lasts.
fn opens_its_own(reaches_its_limit: bool, followed_by: Option<&CaseLink>) -> bool {
    reaches_its_limit && followed_by.is_none()
}

#[cfg(test)]
mod known_before;
#[cfg(test)]
mod logged;
#[cfg(test)]
mod places;
#[cfg(test)]
mod unseen_end;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::KnownBy;

    #[test]
    fn a_wait_opens_an_incident_if_it_is_long_enough_and_no_other_one_follows_it() {
        let first_seen_at = UtcInstant::parse("2026-12-26T07:00:00Z").unwrap();
        let other = CaseLink { id: "a".repeat(64), first_seen_at, known_by: KnownBy::Name };
        assert!(opens_its_own(true, None));
        assert!(!opens_its_own(false, None) && !opens_its_own(true, Some(&other)));
        assert!(!opens_its_own(false, Some(&other)));
    }
}
