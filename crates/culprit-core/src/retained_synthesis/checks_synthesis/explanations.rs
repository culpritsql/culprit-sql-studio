//! Existing native interpreters own qualification and wording; this adapter only selects their exact original.
use crate::evidence::NativeProjection;
use crate::facts::EngineFact;
use crate::retained_synthesis::{LaterHistory, activity, operational_reports::SingleSource};
use crate::telemetry::{ActivityObservation, EngineDiagnosis, NativeDataset, ProviderIncident, recorded_meaning};
use culprit_check_kit::{
    incident_limit::Trouble,
    own_signals::{OwnSignal, Unexplained},
    sections::failures::RecordedFailure,
};
use culprit_checks::{
    blocking::SeenAt,
    case::{CaseExplanation, JudgedExplanation, Originals, of_failed_runs, still_holds},
    views::retained_failures,
};
use culprit_protocol::DeadlockEvent;

pub(crate) mod job_history;
pub mod mssql;
use super::IncidentReferences;
use super::incidents::is_refusal;
use super::queries;
use super::{
    DerivedIncident, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal,
    EarlierAnalyses, EarlierAnswers, Engine, Result, RetainedAccess, Roster, SnapshotDataset, TelemetryRecord, invalid,
};
use crate::retained_synthesis::collected_evidence::deadlocks;
use culprit_model::{
    TelemetryInterval, derived_diagnosis::DerivedClaimKind, i18n::Message, ledger::EarlierPages, locate_error, message,
    workload::heavy::HeavyStatement,
};
pub use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation as Explanation;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, TelemetryRange,
    activity::{ChainRead, ChainReads},
    derived_diagnosis::{participants::DerivedParticipants, responsibility::Responsibility},
    diagnostic_revision::{Recurrence, RevisionEvidence},
    reports::incident_history_report::IncidentHistoryEvidence,
};

/// What follow-ups brought back about a chain: the answers for this case, the earliest first, and the texts of a read
/// before it.
type Texts<'r> = (Vec<ChainRead<'r, ActivityObservation>>, Option<ChainRead<'r, ActivityObservation>>);

pub(super) mod source_answers;
#[cfg(test)]
mod tests;

pub struct IncidentExplanations<'a> {
    pub(super) originals: IncidentReferences<'a>,
    jobs: job_history::JobHistory<'a>,
    earlier: Option<&'a EarlierAnswers>,
    /// What was read of the hours before, or `None` where nobody keeps it.
    hours: Option<&'a EarlierPages>,
    #[cfg(test)]
    explanation_started: std::sync::OnceLock<()>,
}

struct SelectedReport<'a, 'r> {
    input: ReportInput<'a, 'r>,
    original: &'a NativeProjection<'a>,
    position: usize,
    /// The capture that has the text of what was measured, if it isn't the same one.
    definitions: Option<&'a NativeProjection<'a>>,
    originals: &'r IncidentReferences<'a>,
}

impl<'a> SelectedReport<'a, '_> {
    /// The poll that the read was for. That can be a later one than the poll that opened the incident. Few reports need it.
    fn poll(&self) -> Result<Option<&'a NativeProjection<'a>>> {
        let Some(poll) = self.original.source().original_poll() else { return Ok(None) };
        Ok(self.originals.capture(&poll)?.map(|poll| poll.projection()))
    }
}

/// Only a selected input crosses roster admission. Native interpretation cannot
/// accidentally switch to a different dataset or reselect another row afterwards.
enum ReportInput<'a, 'r> {
    Blocking(activity::Activity<'a>),
    CurrentRequest,
    Native(&'r EngineDiagnosis),
    Provider(&'r ProviderIncident),
    Original(OriginalObservation<'a>),
    Statement(&'r HeavyStatement),
}

enum OriginalObservation<'a> {
    Deadlock(&'a DeadlockEvent),
    Cleanup,
    /// The one that the incident is told by comes first, then the others like it.
    Failures(Vec<RecordedFailure<'a>>),
    /// A trouble that the server recorded, in a row that only its engine can read.
    Recorded,
    Native(NativeDataset),
    Unavailable,
}

impl<'a> IncidentExplanations<'a> {
    pub fn new(originals: &'a [&'a NativeProjection<'a>]) -> Self {
        Self {
            originals: IncidentReferences::new(originals),
            jobs: job_history::JobHistory::new(originals),
            earlier: None,
            hours: None,
            #[cfg(test)]
            explanation_started: std::sync::OnceLock::new(),
        }
    }

    pub(super) fn after(self, earlier: EarlierAnalyses<'a>) -> Self {
        Self { earlier: earlier.answers, hours: earlier.hours, ..self }
    }

    /// The answer before this one, if today's one can't see everything that it rests on. The incident links to its first and
    /// its latest capture, so what one between them showed stands only in there. As long as nothing is missing, the
    /// answer is the same wherever it is made.
    pub(super) fn earlier_answer(
        &self,
        episode: &DiagnosticEpisode,
    ) -> Result<Option<(&'a DerivedIncident, Originals)>> {
        let Some(earlier) = self.last_answer(episode) else { return Ok(None) };
        let mut linked = Vec::new();
        for link in RevisionEvidence::episode_links(episode)? {
            let capture = link.target.capture_ref();
            if self.originals.capture(&capture)?.is_none() {
                return Ok(Some((earlier, Originals::SomeAreGone)));
            }
            linked.push(capture);
        }
        let has_more = earlier.case.captures().any(|capture| !linked.contains(&capture));
        Ok(has_more.then_some((earlier, Originals::AllAreHere)))
    }

    /// The last answers about other incidents of the same database or server.
    pub(super) fn other_answers(&self) -> &'a [DerivedIncident] {
        self.earlier.map_or(&[], |earlier| &earlier.others)
    }

    fn last_answer(&self, episode: &DiagnosticEpisode) -> Option<&'a DerivedIncident> {
        let is_before = |answer: &&DerivedIncident| {
            answer.entry.episode_id == episode.id && answer.entry.revision < episode.revision
        };
        let kept = self.earlier.iter().flat_map(|earlier| &earlier.kept);
        kept.filter(is_before).max_by_key(|answer| answer.entry.revision)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_episode_in(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<JudgedExplanation> {
        for (focus, answer) in episode.source_reads.answers() {
            source_answers::verify_answer(&self.originals, focus, answer)?;
        }
        let links = RevisionEvidence::episode_links(episode)?;
        self.validate_ancestry(episode, links)?;
        let report = self.select_report(episode)?;
        // Job history and commit context may read beyond the report and the first basis.
        culprit_evidence::original_projection::admit_originals_in(self.originals.all(), roster)?;
        self.explain(episode, report, roster, None)
    }

    /// The same for an incident of a statement, whose hour is ranked again.
    #[cfg(test)]
    pub(super) fn for_hour_in(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
        rankings: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    ) -> Result<JudgedExplanation> {
        let hour = queries::HourSources { rankings, polls: &[] };
        self.explain(episode, self.select_report(episode)?, roster, Some(hour))
    }

    /// The batch has already checked engine ownership for this selection before running any checks.
    pub(super) fn for_replay(
        &self,
        replay: &super::NativeReplay<'_>,
        episode: &DiagnosticEpisode,
    ) -> Result<JudgedExplanation> {
        let hour = queries::HourSources { rankings: replay.builder, polls: replay.polls };
        self.explain(episode, self.select_report(episode)?, replay.engine.roster(), Some(hour))
    }

    /// What is left of an incident if a part of its evidence belongs to something else: the poll that found it, and the
    /// last answer if that still holds. Nothing that a follow-up brought is used, because it could be about somebody else.
    pub(super) fn without_evidence(
        &self,
        replay: &super::NativeReplay<'_>,
        episode: &DiagnosticEpisode,
    ) -> Result<(JudgedExplanation, Option<&'a DerivedIncident>)> {
        let (mut case, earlier) = match self.poll_alone(episode, replay.engine.roster()) {
            Err(error) if is_refusal(&error) => Default::default(),
            alone => alone?,
        };
        case.go_without_evidence();
        say_if_nobody_looks(episode, &mut case);
        Ok((case.judge(episode.signal.responsible()), earlier))
    }

    fn poll_alone(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
    ) -> Result<(CaseExplanation, Option<&'a DerivedIncident>)> {
        let polls = [opened_in(episode), &episode.latest];
        if !polls.into_iter().all(|row| self.is_its_own(episode, row)) {
            return Ok(Default::default());
        }
        let now = self.seen_later(episode, &episode.latest, roster)?;
        let holds = |last: &&DerivedIncident| still_holds(&last.case.participants, now.as_ref());
        let earlier = self.last_answer(episode).filter(holds);
        let mut case = match earlier {
            Some(last) => {
                let impact = last.case.impact.clone();
                CaseExplanation::after(Explanation::said_in(last), impact, Originals::OneIsRefused)?
            }
            None => CaseExplanation::default(),
        };
        let (opening, hit_most_often) = self.opening(episode, roster, Texts::default())?;
        case.add(opening)?;
        hit_most_often.into_iter().for_each(|sentence| case.claim(DerivedClaimKind::Observed, sentence));
        now.iter().for_each(|now| case.seen_later(now));
        Ok((case, earlier))
    }

    /// The interval of a query history that showed the incident last. A search by time also finds it by that. The capture of
    /// somebody else says nothing about when this incident was seen.
    pub(super) fn recorded_interval(&self, episode: &DiagnosticEpisode) -> Result<Option<TelemetryInterval>> {
        if !self.is_its_own(episode, &episode.latest) {
            return Ok(None);
        }
        let Some(capture) = self.originals.capture(&episode.latest.capture_ref())? else { return Ok(None) };
        let original = capture.projection();
        if original.source().query_history().is_none() {
            return Ok(None);
        }
        Ok(match original.source().observation.range()?.canonical()? {
            TelemetryRange::NativeInterval { interval } => Some(interval),
            _ => None,
        })
    }

    fn select_report<'r>(&'r self, episode: &'r DiagnosticEpisode) -> Result<Option<SelectedReport<'a, 'r>>> {
        let Some(report) = &episode.report else { return Ok(None) };
        let Some((original, position)) = self.originals.resolve(report.evidence())? else { return Ok(None) };
        let input = match report {
            DiagnosticReport::Blocking { .. } => {
                let activity = activity::recorded(original)?;
                culprit_core::analysis::focused_blocking::validate(
                    activity.source(),
                    &activity.rows(),
                    activity.is_read_complete(),
                )?;
                ReportInput::Blocking(activity)
            }
            DiagnosticReport::CurrentRequestWork { .. } => ReportInput::CurrentRequest,
            DiagnosticReport::Native(report) => ReportInput::Native(report),
            DiagnosticReport::OriginalObservation { peers, .. } => match &episode.signal {
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::Provider { incident },
                    ..
                } => ReportInput::Provider(incident),
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::HeavyStatement { opened },
                    ..
                } => ReportInput::Statement(opened),
                _ => {
                    let peers = peers.iter().map(|peer| self.originals.resolve(peer)).collect::<Result<Vec<_>>>()?;
                    let same = peers.into_iter().flatten().filter(|(other, _)| std::ptr::eq(*other, original));
                    let peers: Vec<_> = same.map(|(_, position)| position).collect();
                    ReportInput::Original(OriginalObservation::select(original, position, &peers)?)
                }
            },
        };
        // SQL that a session has shown came with the counters. One other read has all the other texts.
        let is_elsewhere = |text: &&DiagnosticEvidenceRef| text.capture_ref() != report.evidence().capture_ref();
        let definitions = match report.definitions().iter().find(is_elsewhere) {
            Some(text) => self.originals.resolve(text)?.map(|(original, _)| original),
            None => None,
        };
        Ok(Some(SelectedReport { input, original, position, definitions, originals: &self.originals }))
    }

    fn explain(
        &self,
        episode: &DiagnosticEpisode,
        report: Option<SelectedReport<'a, '_>>,
        roster: &Roster,
        hour: Option<queries::HourSources<'_>>,
    ) -> Result<JudgedExplanation> {
        #[cfg(test)]
        self.explanation_started.get_or_init(|| ());
        let unexplained = report.is_none();
        let mut case = match self.earlier_answer(episode)? {
            Some((earlier, originals)) => {
                CaseExplanation::after(Explanation::said_in(earlier), earlier.case.impact.clone(), originals)?
            }
            None => CaseExplanation::default(),
        };
        if self.earlier.is_some_and(|earlier| earlier.not_kept.contains(&episode.id)) {
            case.miss_the_earlier_answer();
        }
        // Whoever was there when it opened keeps its place. Every later answer adds to it.
        let texts = (self.answers(episode)?, self.chain_read(episode.earlier_texts.as_ref())?);
        let (opening, hit_most_often) = self.opening(episode, roster, texts)?;
        case.add(opening)?;
        if let Some(selected) = report {
            case.add(from_report(selected, episode, &self.jobs, roster, hour, self.other_answers())?)?;
        }
        source_answers::append(&self.originals, episode, roster, &mut case)?;
        let has_answer = !unexplained || episode.source_reads.iter().any(|stage| stage.answered().is_some());
        let own = episode.signal.of_its_engine().filter(|_| !has_answer);
        if let Some(said) = own.and_then(|own| own.unanswered(without_answer(episode))) {
            case.add(said)?;
        }
        if let Some((basis, position)) = self.originals.resolve(&episode.first)? {
            let owner = roster.require(&basis.source().target.engine())?;
            if let TelemetryRecord::Activity(actor) = &basis.records()[position].row().record {
                if unexplained {
                    let poll = activity::recorded(basis)?;
                    let answers = self.answers(episode)?;
                    let answers = ChainReads::from(answers.as_slice());
                    let mut recorded = Self::recorded_request(&poll, actor, episode, answers, owner)?;
                    if case.has_claims() {
                        // An answer about the whole database gave the cause. It doesn't name the request that waited.
                        recorded = Explanation { victim_summary: recorded.victim_summary, ..Explanation::default() };
                    }
                    case.add(recorded)?;
                }
                if let Some(code) = &actor.code {
                    case.claim(DerivedClaimKind::Observed, culprit_checks::blocking::code_note(code));
                }
                if let Some(commit) =
                    crate::analysis::commit_pipeline::incident_in(self.originals.all(), &episode.first, actor, owner)?
                {
                    case.add(commit)?;
                }
            }
        }
        if episode.signal.asks_about_others() {
            // A report can stand on a read that added nothing, and that one says too what it missed.
            let of_report = episode.report.as_ref().map(|report| report.evidence().capture_ref());
            let of_report = of_report.filter(|own| episode.answers.iter().all(|answer| answer.capture != *own));
            let mut answers = self.answers(episode)?;
            answers.extend(self.chain_read(of_report.as_ref())?);
            let (taken, issue) = (case.participants(), episode.issue.as_ref());
            let gaps = culprit_checks::blocking::about_gaps(taken, episode.analysis, issue, answers.as_slice().into());
            let earlier = culprit_checks::blocking::about_earlier_texts(taken);
            earlier.into_iter().chain(gaps).for_each(|sentence| case.add_limitation(sentence));
        }
        hit_most_often.into_iter().for_each(|sentence| case.claim(DerivedClaimKind::Observed, sentence));
        let how_often = match &episode.recurrence {
            Some(Recurrence::Wait(seen)) => culprit_checks::blocking::how_often(seen),
            Some(Recurrence::Statement(returned)) => culprit_checks::work_share::incident::came_back(returned),
            Some(Recurrence::Runs(runs)) => culprit_checks::blocking::how_long(runs),
            None => self.same_deadlocks(episode, roster)?.into_iter().collect(),
        };
        let whole_hour = culprit_checks::work_share::incident::whole_hour(&episode.whole_hour);
        let goes_on = episode.goes_on_in.as_ref().map(culprit_checks::blocking::goes_on_in);
        let earlier = episode.earlier.as_ref().map(culprit_checks::following::goes_on_from);
        let happened = episode.moments.iter().flat_map(culprit_checks::moments::happened);
        let sentences = happened.chain(whole_hour).chain(how_often).chain(episode.normal_by_now());
        for sentence in sentences.chain(goes_on).chain(earlier) {
            case.claim(DerivedClaimKind::Observed, sentence);
        }
        self.add_later_history(episode, roster, &mut case)?;
        for poll in episode.peak.iter().chain([&episode.latest]).filter(|poll| *poll != opened_in(episode)) {
            self.seen_later(episode, poll, roster)?.iter().for_each(|seen| case.seen_later(seen));
        }
        say_if_nobody_looks(episode, &mut case);
        Ok(case.judge(episode.signal.responsible()))
    }

    /// That this deadlock is one of a pattern. The finding about the pattern goes on, and this incident is over, so it says
    /// how often it was until then.
    fn same_deadlocks(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Option<Message>> {
        let is_one = matches!(
            episode.signal,
            DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::DeadlockEvent, .. }
        );
        let Some(hours) = self.hours.filter(|_| is_one) else { return Ok(None) };
        let Some((original, position)) = self.originals.resolve(&episode.first)? else { return Ok(None) };
        let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
        let times = deadlocks::times_until_row(original, position, engine, &hours.hours)?;
        Ok(culprit_checks::deadlocks::incident::came_back(times))
    }

    /// The history gets an hour only when it's over, so a read of it can say more than everything before.
    fn add_later_history(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
        case: &mut CaseExplanation,
    ) -> Result<()> {
        let Some(history) = self.later_history(episode, roster)? else { return Ok(()) };
        case.improve(|participants| history.improve(participants));
        Ok(())
    }

    /// `None` if no read of the history has said more about this incident, or if it's gone.
    pub(super) fn later_history(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
    ) -> Result<Option<LaterHistory<'a>>> {
        let Some(read) = &episode.query_history else { return Ok(None) };
        let Some(original) = self.originals.capture(read)? else { return Ok(None) };
        let original = original.projection();
        let engine = roster.require(&original.source().target.engine())?;
        LaterHistory::of(engine, original)?.map(Some).ok_or_else(|| locate_error!(invalid()))
    }

    /// What was there when the incident opened, also if every later question found nothing: everybody whom the poll saw,
    /// or the statement that was measured. The sentence says whom a wait for the same thing hit most often.
    fn opening(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
        texts: Texts<'_>,
    ) -> Result<(Explanation, Option<Message>)> {
        let mut opening = Explanation::default();
        let mut hit_most_often = None;
        if let Some(poll) = self.taking_part(episode, opened_in(episode), roster, texts)? {
            opening.participants = poll.participants;
            poll.lacks.into_iter().for_each(|sentence| opening.add_limitation(sentence));
            hit_most_often = poll.hit_most_often;
        } else if episode.signal.heavy_statement().is_none()
            // Its report has the whole hour, and names it with all its queries.
            && let Some(measured) = queries::of_incident(&self.originals, episode)?
        {
            opening.participants.add(measured)?;
        }
        Ok((opening, hit_most_often))
    }

    /// Everybody whom a later poll of the incident saw. `None` if it is gone, or if it is about another request.
    fn seen_later(
        &self,
        episode: &DiagnosticEpisode,
        poll: &DiagnosticEvidenceRef,
        roster: &Roster,
    ) -> Result<Option<DerivedParticipants>> {
        match self.taking_part(episode, poll, roster, Texts::default()) {
            Err(error) if is_refusal(&error) => Ok(None),
            seen => Ok(seen?.map(|poll| poll.participants)),
        }
    }

    /// Everybody whom this poll saw. No other request can stand in for the one of the incident.
    fn taking_part(
        &self,
        episode: &DiagnosticEpisode,
        seen_in: &DiagnosticEvidenceRef,
        roster: &Roster,
        (answers, earlier): Texts<'_>,
    ) -> Result<Option<SeenInPoll>> {
        let Some((poll, position)) = self.originals.resolve(seen_in)? else { return Ok(None) };
        let TelemetryRecord::Activity(actor) = &poll.records()[position].row().record else { return Ok(None) };
        if episode.signal.activity_key() != Some(&actor.key) {
            return Err(locate_error!(invalid()));
        }
        let owner = roster.require(&poll.source().target.engine())?;
        let recorded = activity::recorded(poll)?;
        let frame = recorded.frame()?;
        let contended = episode.signal.contended();
        let contended = contended.as_ref();
        let seen = SeenAt::from(&frame).with_answers(&answers).with_earlier(earlier);
        let participants = culprit_checks::blocking::taking_part(&seen, &actor.key, contended, owner.spec())?;
        Ok(Some(SeenInPoll {
            lacks: culprit_checks::blocking::about_transactions(&participants, &frame.native().coverage),
            hit_most_often: contended.and_then(|contended| culprit_checks::blocking::hit_most_often(&seen, contended)),
            participants,
        }))
    }

    /// What the server said about the chain when it was asked for this incident, the earliest answer first.
    fn answers<'r>(&'r self, episode: &'r DiagnosticEpisode) -> Result<Vec<ChainRead<'r, ActivityObservation>>> {
        episode.answers.iter().filter_map(|answer| self.chain_read(Some(&answer.capture)).transpose()).collect()
    }

    /// What this capture brought back about the sessions that a poll had named.
    fn chain_read<'r>(
        &'r self,
        capture: Option<&'r DiagnosticCaptureRef>,
    ) -> Result<Option<ChainRead<'r, ActivityObservation>>> {
        let Some(capture) = capture else { return Ok(None) };
        let Some(read) = self.originals.capture(capture)? else { return Ok(None) };
        let read = read.projection();
        if let Some(said) = read.source().investigation_snapshot().and_then(|fact| fact.asked_texts(capture)) {
            return Ok(Some(said));
        }
        let rows = read.records().iter().filter_map(|record| record.row().record.activity_observation()).collect();
        let found = read.source().observation.focused_blocking_result();
        Ok(found.map(|(point, result)| result.read(rows, &point.observed_until, capture)))
    }
}

/// What one poll says about an incident.
struct SeenInPoll {
    participants: DerivedParticipants,
    /// What the server didn't show about them.
    lacks: Option<Message>,
    /// Whom a wait for the same thing hit most often.
    hit_most_often: Option<Message>,
}

/// An incident that no poll shows starts at the row of a later read. The request belongs to the poll that this read was for.
fn opened_in(episode: &DiagnosticEpisode) -> &DiagnosticEvidenceRef {
    episode.signal.seen_by_read().map_or(&episode.first, |seen| seen.request)
}

/// What an engine needs to know about an incident to say that its cause is unknown.
fn without_answer(episode: &DiagnosticEpisode) -> Unexplained<'_> {
    Unexplained { issue: episode.issue.as_ref(), lifecycle: episode.lifecycle }
}

/// The trouble may still be there, so the answer keeps what to do about it. But nobody has looked since.
fn say_if_nobody_looks(episode: &DiagnosticEpisode, case: &mut CaseExplanation) {
    if episode.lifecycle == DiagnosticLifecycle::NoLongerObserved {
        case.add_limitation(culprit_checks::views::incident_history::no_longer_observed(&episode.last_seen_at));
    }
    if let Some(ended) = &episode.not_followed {
        case.add_limitation(culprit_checks::following::ended(ended, &episode.last_seen_at));
    }
}

fn from_report<'a>(
    selected: SelectedReport<'a, '_>,
    episode: &DiagnosticEpisode,
    jobs: &job_history::JobHistory<'a>,
    roster: &Roster,
    hour: Option<queries::HourSources<'_>>,
    others: &[DerivedIncident],
) -> Result<Explanation> {
    let SelectedReport { original, position, definitions, .. } = selected;
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    match selected.input {
        ReportInput::Blocking(activity) => blocking_impl(&activity, engine),
        ReportInput::CurrentRequest => current_work(original, position, engine.owner(), engine.roster()),
        ReportInput::Native(report) => selected.explain_native(report, engine),
        ReportInput::Original(observation) => {
            observation.explain(original, position, engine, Some((episode.signal.responsible(), others)))
        }
        ReportInput::Statement(opened) => {
            let history = episode.scope.population.history().ok_or_else(|| locate_error!(invalid()))?;
            let recorded = queries::Recorded { original, definitions, history };
            queries::of_hour(&recorded, opened, engine, episode.signal.responsible(), hour)
        }
        ReportInput::Provider(incident) => {
            let native = incident.native();
            let mut explanation = Explanation::from_messages(
                DerivedClaimKind::Observed,
                native.title(),
                native.next_step(episode.lifecycle),
                native.verification(),
            );
            if let Some(detail) =
                incident.describe_original(original.source(), &original.records()[position].row().record)
            {
                explanation.claim(DerivedClaimKind::Observed, detail.explanation);
                if episode.lifecycle != DiagnosticLifecycle::Resolved
                    && let Some(action) = detail.investigation
                {
                    explanation.action = Some(action);
                }
            }
            jobs.annotate(original, position, &mut explanation)?;
            Ok(explanation)
        }
    }
}

pub(crate) fn operational_point<'a>(
    original: &'a NativeProjection<'a>,
    position: usize,
) -> Result<&'a crate::Observation> {
    original
        .records()
        .get(position)
        .and_then(|row| row.row().record.operational())
        .ok_or_else(|| locate_error!(invalid()))
}

pub fn current_work(
    original: &NativeProjection<'_>,
    position: usize,
    owner: Engine,
    roster: &Roster,
) -> Result<Explanation> {
    let point = SingleSource::original(original, owner, roster)?.input.focused_point(position)?;
    let report = crate::analysis::current_request_work::explain_recorded(
        original.source(),
        std::slice::from_ref(point),
        original.is_read_complete(),
    )?;
    Ok(culprit_checks::views::current_request_work::incident(report, &point.key))
}

pub fn blocking_in(original: &NativeProjection<'_>, roster: &Roster) -> Result<Explanation> {
    let source = original.source();
    culprit_evidence::original_projection::admit_records_in(
        source,
        original.records().iter().map(|record| record.row()),
        roster,
    )?;
    let engine = RetainedAccess::resolve(roster, source.target.engine())?;
    blocking_impl(&activity::recorded(original)?, engine)
}

fn blocking_impl(activity: &activity::Activity<'_>, engine: RetainedAccess<'_>) -> Result<Explanation> {
    let source = activity.source();
    let (report, frame) = activity::blocking(activity, engine.roster())?;
    let (_, result) = source.observation.focused_blocking_result().ok_or_else(|| locate_error!(invalid()))?;
    let closure = culprit_checks::views::focused_blocking::FocusedClosure { frame: &frame, result };
    let owner = engine.owner();
    closure.incident(report, owner.spec(), |head, wait, lock| {
        crate::engines::native_spec(owner).incidents().focused_lock_guidance(head, wait, lock)
    })
}

#[cfg(any(test, feature = "test-support"))]
pub fn original_observation_in(
    original: &NativeProjection<'_>,
    position: usize,
    roster: &Roster,
) -> Result<Explanation> {
    culprit_evidence::original_projection::references::verified_range::<crate::evidence::NativeRange>(original)?;
    let observation = OriginalObservation::select(original, position, &[])?;
    let source = original.source();
    culprit_evidence::original_projection::admit_records_in(
        source,
        original.records().iter().map(|row| row.row()),
        roster,
    )?;
    observation.explain(original, position, RetainedAccess::resolve(roster, source.target.engine())?, None)
}

impl<'a> OriginalObservation<'a> {
    fn select(original: &'a NativeProjection<'a>, position: usize, peers: &[usize]) -> Result<Self> {
        let source = original.source();
        let records = original.records();
        let record = &records.get(position).ok_or_else(|| locate_error!(invalid()))?.row().record;
        let selected = if source.observation.events().is_some() {
            let TelemetryRecord::Deadlock(event) = record else { return Err(locate_error!(invalid())) };
            Self::Deadlock(event)
        } else {
            match source.observation.snapshot().map(|header| header.dataset) {
                Some(SnapshotDataset::Cleanup) => {
                    if !record.operational().is_some_and(crate::Observation::has_a_cleanup_incident) {
                        return Err(locate_error!(invalid()));
                    }
                    Self::Cleanup
                }
                Some(SnapshotDataset::NativeFailures) => Self::Failures(failures(original, position, peers)?),
                Some(SnapshotDataset::Operational) => Self::Recorded,
                Some(SnapshotDataset::Native(dataset)) => {
                    crate::engines::native_spec_for_id(&source.target.engine())
                        .incidents()
                        .validate_dataset(dataset, record.operational())?;
                    Self::Native(dataset)
                }
                _ => Self::Unavailable,
            }
        };
        culprit_evidence::original_projection::validate_native_records(source, records.iter().map(|row| row.row()))?;
        Ok(selected)
    }

    /// `incident` has who can be responsible for it, and the last answers about others of the same database or server.
    fn explain(
        self,
        original: &NativeProjection<'_>,
        position: usize,
        engine: RetainedAccess<'_>,
        incident: Option<(Responsibility, &[DerivedIncident])>,
    ) -> Result<Explanation> {
        match self {
            Self::Deadlock(event) => {
                let graph = original.source().retained_deadlocks(engine.owner())?.graph(event)?;
                culprit_checks::deadlocks::incident::retained(graph, engine.owner(), &original.reference(position)?)
            }
            Self::Cleanup => {
                let report = crate::retained_synthesis::collected_resources::cleanup::from_original(original)?;
                culprit_evidence::original_projection::cleanup::incident(original, position, report)
            }
            Self::Failures(failed) => {
                let report = crate::retained_synthesis::collected_resources::native_failures_from_original(original)?;
                let [first, ..] = failed.as_slice() else { return Err(locate_error!(invalid())) };
                let said = retained_failures::incident(first, report, engine.owner(), &original.reference(position)?)?;
                let Some((rule, others)) = incident else { return Ok(said) };
                let (owner, others) = (engine.owner(), others.iter().map(|other| &other.case.participants));
                of_failed_runs(said, &failed, owner.grammar(), owner.spec(), rule, others)
            }
            Self::Recorded => recorded(original, position),
            Self::Native(dataset) => {
                crate::native_spec(engine.owner()).incidents().explain_dataset(dataset, original, position, engine)
            }
            Self::Unavailable => Ok(Explanation::default()),
        }
    }
}

/// In the words of its engine, with links to the rows that belong to it.
fn recorded(original: &NativeProjection<'_>, position: usize) -> Result<Explanation> {
    let records: Vec<_> = original.records().iter().map(|row| &row.row().record).collect();
    let Some(meaning) = recorded_meaning(original.source(), &records, position)? else {
        return Ok(Explanation::default());
    };
    let beside = meaning.beside.into_iter().map(|(place, label)| {
        let reference = original.reference(place)?;
        Ok(IncidentHistoryEvidence {
            label,
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: message!("view.incident_history.evidence.referenced").into(),
        })
    });
    Ok(Explanation {
        victim_summary: Some(meaning.title),
        claims: vec![(DerivedClaimKind::Observed, meaning.mechanism)],
        action: Some(meaning.action),
        verify: Some(meaning.verify),
        context_evidence: beside.collect::<Result<_>>()?,
        ..Default::default()
    })
}

/// The selected failure and then its peers. They are meaningful only in an original made entirely of failures.
fn failures<'a>(
    original: &'a NativeProjection<'a>,
    position: usize,
    peers: &[usize],
) -> Result<Vec<RecordedFailure<'a>>> {
    // The log of one database doesn't have to name it.
    let database = original.source().target.database().map(|database| database.database.as_str());
    let mut selected = None;
    let mut others = Vec::new();
    for (index, row) in original.records().iter().enumerate() {
        let failed = row
            .row()
            .record
            .operational()
            .and_then(|point| point.body.engine_fact())
            .and_then(EngineFact::recorded_failure)
            .ok_or_else(|| locate_error!(invalid()))?;
        let failed = RecordedFailure { database: failed.database.or(database), ..failed };
        if index == position {
            selected = Some(failed);
        } else if peers.contains(&index) {
            others.push(failed);
        }
    }
    let selected = selected.ok_or_else(|| locate_error!(invalid()))?;
    Ok(std::iter::once(selected).chain(others).collect())
}
