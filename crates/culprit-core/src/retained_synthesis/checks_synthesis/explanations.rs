//! Existing native interpreters own qualification and wording; this adapter only selects their exact original.
use crate::evidence::NativeProjection;
use crate::facts::EngineFact;
use crate::retained_synthesis::{LaterHistory, activity, operational_reports::SingleSource};
use crate::telemetry::{
    ActivityObservation, CounterIncidentFrame, DiagnosticOriginalEvidence, DiagnosticOriginalRow, EngineDiagnosis,
    NativeDataset, ProviderIncident, recorded_meaning,
};
use culprit_check_kit::{
    incident_limit::Trouble,
    own_conditions::{MeantStatement, RecordedRun},
    own_policies::OwnPolicies,
    sections::failures::RecordedFailure,
};
use culprit_checks::{
    blocking::SeenAt,
    case::{CaseExplanation, CasePart, Originals, Refusal, of_a_record, of_changed_rows, of_failed_runs},
    views::retained_failures,
};
use culprit_protocol::DeadlockEvent;

pub(crate) mod job_history;
mod machines;
mod named_parts;
use super::IncidentReferences;
use super::queries;
use super::{
    DerivedIncident, DiagnosticEpisode, DiagnosticOriginalCondition, DiagnosticReport, DiagnosticSignal,
    EarlierAnalyses, EarlierAnswers, Engine, Result, RetainedAccess, Roster, SnapshotDataset, TelemetryRecord, invalid,
};
use crate::analysis::commit_pipeline;
use crate::retained_synthesis::collected_evidence::deadlocks;
use culprit_evidence::original_projection::{
    references::{RefusedCaptures, RefusedOriginal},
    usable,
};
use culprit_model::{
    TelemetryInterval, derived_diagnosis::DerivedClaimKind, i18n::Message, ledger::EarlierPages, locate_error, message,
    moment::MomentTrouble, plan::ActivityClient, workload::heavy::HeavyStatement,
};
pub use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation as Explanation;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, TelemetryRange,
    activity::ChainRead,
    capture_digest,
    derived_diagnosis::{
        participants::{DerivedParticipant, DerivedParticipants, DerivedWhen},
        responsibility::Responsibility,
    },
    diagnostic_revision::{Recurrence, RevisionEvidence},
    reports::incident_history_report::IncidentHistoryEvidence,
};

/// What follow-ups brought back about a chain: the answers for this case, the earliest first, and the texts of a read
/// before it.
type Texts<'s, 'r> = (&'s [ChainRead<'r, ActivityObservation>], Option<ChainRead<'r, ActivityObservation>>);

/// What an incident about a deadlock knows of the others like it.
struct SameDeadlocks {
    /// The same for all of them.
    key: String,
    /// That it is one of a pattern. The finding about the pattern goes on, and this incident is over, so it says how often
    /// it was until then.
    came_back: Option<Message>,
}

mod answer;
use answer::Answer;
pub(super) use answer::Answered;
pub(super) mod source_answers;
#[cfg(test)]
mod tests;
mod unanswered;

pub struct IncidentExplanations<'a> {
    pub(super) originals: IncidentReferences<'a>,
    jobs: job_history::JobHistory<'a>,
    earlier: Option<&'a EarlierAnswers>,
    /// What was read of the hours before, or `None` where nobody keeps it.
    hours: Option<&'a EarlierPages>,
    #[cfg(test)]
    explanation_started: std::sync::OnceLock<()>,
}

/// The answer before this one, with what became of its captures.
struct Earlier<'a> {
    answer: &'a DerivedIncident,
    originals: Originals,
    /// Why some of them can't be used. What rests on them isn't taken over.
    refused: Vec<culprit_model::Error>,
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

    /// The same with those that their reader refused. An incident that refers to one says why it goes without it.
    pub fn with_refused(self, refused: &'a [RefusedOriginal]) -> Self {
        Self { originals: self.originals.with_refused(refused), ..self }
    }

    /// The same for an incident that can't use some of these captures.
    pub(super) fn refusing(&self, refused: RefusedCaptures) -> Self {
        let originals = self.originals.refusing(refused);
        let jobs = job_history::JobHistory::new(&originals.usable());
        let (earlier, hours) = (self.earlier, self.hours);
        #[cfg(test)]
        let explanation_started = std::sync::OnceLock::new();
        Self {
            originals,
            jobs,
            earlier,
            hours,
            #[cfg(test)]
            explanation_started,
        }
    }

    /// The answer before this one, if today's one can't see everything that it rests on. The incident links to its first and
    /// its latest capture, so what one between them showed stands only in there. As long as nothing is missing, the
    /// answer is the same wherever it is made.
    ///
    /// Two things can be wrong with a capture that the earlier answer had. If nobody can read it any more, what was
    /// established from it stays. If it is still the one that was read then and what it says can't be right, nothing that
    /// rests on it is taken over. One that came later and can't be used says nothing against the earlier answer. That
    /// one stays then too, because the report about the incident can rest on the later capture alone.
    fn earlier_answer(&self, episode: &DiagnosticEpisode) -> Result<Option<Earlier<'a>>> {
        let Some(answer) = self.last_answer(episode) else { return Ok(None) };
        let rests_on: Vec<_> = answer.case.captures().collect();
        let linked_then = answer.entry.evidence.iter().map(|link| &link.capture);
        let had: Vec<_> = rests_on.iter().chain(linked_then).collect();
        let (mut linked, mut refused, mut why) = (Vec::new(), Vec::new(), Vec::new());
        let mut is_gone = false;
        for link in RevisionEvidence::episode_links(episode)? {
            let capture = link.target.capture_ref();
            match usable(self.originals.capture(&capture))? {
                Ok(Some(_)) => linked.push(capture),
                Ok(None) => is_gone = true,
                Err(reason) => match had.iter().find(|read| read.capture == capture.capture) {
                    Some(read) if self.originals.holds(read) && Refusal::of(&reason).doubts_the_content() => {
                        refused.push(capture.capture);
                        why.push(reason);
                    }
                    Some(_) | None => is_gone = true,
                },
            }
        }
        let has_more = || rests_on.iter().any(|capture| !linked.contains(capture));
        let originals = if !refused.is_empty() {
            Originals::SomeAreRefused(refused)
        } else if is_gone {
            Originals::SomeAreGone
        } else if has_more() {
            Originals::AllAreHere
        } else {
            return Ok(None);
        };
        Ok(Some(Earlier { answer, originals, refused: why }))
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

    /// The answer of an incident whose captures can all be used. Otherwise the reason why the first of them can't.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_episode_in(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
    ) -> Result<culprit_checks::case::JudgedExplanation> {
        for (focus, answer) in episode.source_reads.answers() {
            source_answers::verify_answer(&self.originals, focus, answer)?;
        }
        RevisionEvidence::episode_links(episode)?.into_iter().try_for_each(|link| self.validate_link(episode, link))?;
        self.validate_recovery(episode)?;
        // Job history and commit context may read beyond the report and the first basis.
        culprit_evidence::original_projection::admit_originals_in(&self.originals.usable(), roster)?;
        self.explain(episode, roster, None)?.whole()
    }

    /// The same from whatever can be used, and why the rest can't.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_what_is_usable(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
    ) -> Result<(culprit_checks::case::JudgedExplanation, Vec<culprit_model::Error>)> {
        let Answered { explained, refused, .. } = self.explain(episode, roster, None)?;
        Ok((explained, refused))
    }

    /// The same for an incident of a statement, whose hour is ranked again.
    #[cfg(test)]
    pub(super) fn for_hour_in(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
        rankings: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    ) -> Result<Answered<'a>> {
        self.explain(episode, roster, Some(queries::HourSources { rankings, polls: &[] }))
    }

    /// The batch has already checked engine ownership for this selection before running any checks.
    pub(super) fn for_replay(
        &self,
        replay: &super::NativeReplay<'_>,
        episode: &DiagnosticEpisode,
    ) -> Result<Answered<'a>> {
        let hour = queries::HourSources { rankings: replay.builder, polls: replay.polls };
        self.explain(episode, replay.engine.roster(), Some(hour))
    }

    /// The interval of a query history that showed the incident last. A search by time also finds it by that.
    fn recorded_interval(&self, episode: &DiagnosticEpisode) -> Result<Option<TelemetryInterval>> {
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

    /// The capture that has the texts of what the report measured, if it isn't the report's own.
    fn definitions(&self, report: &DiagnosticReport) -> Result<Option<&'a NativeProjection<'a>>> {
        // SQL that a session has shown came with the counters. One other read has all the other texts.
        let is_elsewhere = |text: &&DiagnosticEvidenceRef| text.capture_ref() != report.evidence().capture_ref();
        let Some(text) = report.definitions().iter().find(is_elsewhere) else { return Ok(None) };
        Ok(self.originals.resolve(text)?.map(|(original, _)| original))
    }

    fn select_report<'r>(
        &'r self,
        episode: &'r DiagnosticEpisode,
        definitions: Option<&'a NativeProjection<'a>>,
    ) -> Result<Option<SelectedReport<'a, 'r>>> {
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
                    let own = peers.iter().filter(|peer| peer.capture_ref() == report.evidence().capture_ref());
                    let own = own.map(|peer| self.originals.resolve(peer)).collect::<Result<Vec<_>>>()?;
                    let peers: Vec<_> = own.into_iter().flatten().map(|(_, position)| position).collect();
                    ReportInput::Original(OriginalObservation::select(original, position, &peers)?)
                }
            },
        };
        Ok(Some(SelectedReport { input, original, position, definitions, originals: &self.originals }))
    }

    fn explain(
        &self,
        episode: &DiagnosticEpisode,
        roster: &Roster,
        hour: Option<queries::HourSources<'_>>,
    ) -> Result<Answered<'a>> {
        #[cfg(test)]
        self.explanation_started.get_or_init(|| ());
        let mut answer = Answer::default();
        let earlier = self.earlier_answer(episode)?.map(|Earlier { answer: earlier, originals, refused }| {
            let taken = CaseExplanation::after(Explanation::said_in(earlier), earlier.case.impact.clone(), originals);
            if let Some(taken) = answer.part(CasePart::EarlierAnswer, taken)? {
                answer.case = taken;
            }
            refused.into_iter().for_each(|reason| answer.go_without(CasePart::EarlierAnswer, reason));
            Ok::<_, culprit_model::Error>(earlier)
        });
        let earlier = earlier.transpose()?;
        if self.earlier.is_some_and(|earlier| earlier.not_kept.contains(&episode.id)) {
            answer.case.miss_the_earlier_answer();
        }
        // Whoever was there when it opened keeps its place. Every later answer adds to it.
        // A report can stand on a read that added nothing, and that one says too what it missed.
        let of_report = episode.report.as_ref().map(|report| report.evidence().capture_ref());
        let of_report = of_report.filter(|own| episode.answers.iter().all(|answer| answer.capture != *own));
        let mut answers = Vec::new();
        for read in &episode.answers {
            answers.extend(answer.part(CasePart::ChainAnswer, self.chain_read(Some(&read.capture)))?.flatten());
        }
        let texts = self.chain_read(episode.earlier_texts.as_ref());
        let texts = answer.part(CasePart::ChainAnswer, texts)?.flatten();
        let mut hit_most_often = None;
        let opening = self.opening(episode, roster, (&answers, texts));
        let mut begins_with = episode.opened_in();
        match answer.part(CasePart::Opening, opening)?.unwrap_or(Opening::Gone) {
            Opening::Read(said, sentence) => {
                answer.add(CasePart::Opening, Ok(Some(*said)))?;
                hit_most_often = sentence;
            }
            Opening::Gone => {
                if let Some((poll, sentence)) = self.begin_later(episode, roster, &answers, &mut answer)? {
                    (begins_with, hit_most_often) = (poll, sentence);
                }
            }
        }
        answer.add(CasePart::Opening, self.named_parts(episode))?;
        let definitions = episode.report.as_ref().map(|report| self.definitions(report)).transpose();
        let definitions = answer.part(CasePart::StatementText, definitions)?.flatten().flatten();
        let report = self.select_report(episode, definitions).and_then(|selected| {
            let explain = |selected| from_report(selected, episode, &self.jobs, roster, hour, self.other_answers());
            selected.map(explain).transpose()
        });
        let unexplained = !answer.add(CasePart::Report, report)?;
        answer.add(CasePart::Report, self.recorded_run(episode))?;
        source_answers::append(&self.originals, episode, roster, &mut answer)?;
        let seen = answer.part(CasePart::Opening, self.originals.resolve(&episode.first))?.flatten();
        if seen.is_some_and(|(original, _)| original.source().only_can_be_read()) {
            answer.case.add_limitation(message!("view.synthesis.limit.read_only_database"));
        }
        let seen = seen.and_then(|(poll, position)| match &poll.records()[position].row().record {
            TelemetryRecord::Activity(actor) => Some((poll, &**actor)),
            _ => None,
        });
        let poll_has_the_cause = culprit_checks::views::unanswered::poll_has_the_cause(episode.trigger());
        if unexplained || poll_has_the_cause {
            let is_answered = episode.source_reads.iter().any(|stage| stage.answered().is_some());
            let said = match seen {
                None if is_answered => Ok(Explanation::default()),
                seen => self.unanswered(episode, seen, answers.as_slice().into(), roster),
            };
            let has_cause = !poll_has_the_cause && answer.case.has_claims();
            let said = said.map(|said| match has_cause {
                // An answer about the whole database gave the cause. It doesn't name the request that waited.
                true => Explanation { victim_summary: said.victim_summary, ..Explanation::default() },
                false => said,
            });
            answer.add(CasePart::Opening, said.map(Some))?;
        }
        if let Some((poll, actor)) = seen {
            answer.observed(actor.code.as_ref().map(culprit_checks::blocking::code_note));
            let owner = roster.require(&poll.source().target.engine())?;
            let log = commit_pipeline::incident_in(&self.originals.usable(), &episode.first, actor, owner);
            if let Some(log) = answer.part(CasePart::Log, log)? {
                log.refused.into_iter().for_each(|reason| answer.go_without(CasePart::Log, reason));
                answer.add(CasePart::Log, Ok(log.said))?;
            }
        }
        if episode.signal.asks_about_others() {
            let of_report = answer.part(CasePart::Report, self.chain_read(of_report.as_ref()))?.flatten();
            answers.extend(of_report);
            let (taken, issue) = (answer.case.participants(), episode.issue.as_ref());
            let gaps = culprit_checks::blocking::about_gaps(taken, episode.analysis, issue, answers.as_slice().into());
            let earlier = culprit_checks::blocking::about_earlier_texts(taken);
            let sentences: Vec<_> = earlier.into_iter().chain(gaps).collect();
            sentences.into_iter().for_each(|sentence| answer.case.add_limitation(sentence));
        }
        let machines = self.machines(episode)?;
        if let Some((read_at, reason)) = machines.refused {
            answer.go_without(CasePart::Machines { read_at: &read_at }, reason);
        }
        // Nobody takes part in it, so nothing here can contradict it.
        answer.case.add(machines.said)?;
        answer.observed(hit_most_often);
        let same = answer.part(CasePart::Pattern, self.same_deadlocks(episode, roster))?.flatten();
        let (key, came_back) = match same {
            Some(SameDeadlocks { key, came_back }) => (Some(key), came_back),
            None => (episode.trouble_key()?, None),
        };
        let trouble = key.map(|key| MomentTrouble { key, is_deadlock: episode.signal.is_deadlock() });
        let how_often = match &episode.recurrence {
            Some(Recurrence::Wait(seen)) => culprit_checks::blocking::how_often(seen),
            Some(Recurrence::Statement(returned)) => culprit_checks::work_share::incident::came_back(returned),
            Some(Recurrence::Runs(runs)) => culprit_checks::blocking::how_long(runs),
            None => came_back.into_iter().collect(),
        };
        let whole_hour = culprit_checks::work_share::incident::whole_hour(&episode.whole_hour);
        let goes_on = episode.goes_on_in.as_ref().map(culprit_checks::blocking::goes_on_in);
        let goes_on_from = episode.earlier.as_ref().map(culprit_checks::following::goes_on_from);
        let happened = episode.moments.iter().flat_map(culprit_checks::moments::happened);
        let sentences = happened.chain(whole_hour).chain(how_often).chain(episode.normal_by_now());
        answer.observed(sentences.chain(goes_on).chain(goes_on_from));
        // The history gets an hour only when it's over, so a read of it can say more than everything before.
        let history = answer.part(CasePart::QueryHistory, self.later_history(episode, roster))?.flatten();
        if let Some(history) = &history {
            answer.case.improve(|participants| history.improve(participants));
        }
        answer.add(CasePart::CountedAround, self.changed_most_rows(episode))?;
        for poll in later_polls(episode).filter(|poll| *poll != begins_with) {
            let seen = answer.part(CasePart::SeenLater, self.seen_later(episode, poll, roster))?.flatten();
            seen.iter().for_each(|seen| answer.case.seen_later(seen));
        }
        let last = if episode.latest == episode.first { CasePart::Opening } else { CasePart::SeenLater };
        let interval = answer.part(last, self.recorded_interval(episode))?.flatten();
        if let Some(proof) = &episode.recovery {
            answer.part(CasePart::End, self.originals.capture(proof.capture()).map(|_| ()))?;
        }
        for reason in self.originals.refused().values().filter(|reason| !answer.knows(reason)).collect::<Vec<_>>() {
            answer.go_without(CasePart::Other, reason.clone());
        }
        say_what_is_left_open(episode, &mut answer.case);
        let Answer { case, refused } = answer;
        let explained = case.judge(episode.signal.declared().responsible);
        Ok(Answered { explained, earlier, history, interval, trouble, refused })
    }

    /// Who ran the statement that the incident is about, and when, as the server's record of that run says.
    fn recorded_run(&self, episode: &DiagnosticEpisode) -> Result<Option<Explanation>> {
        let DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Engine(condition), .. } =
            &episode.signal
        else {
            return Ok(None);
        };
        let Some(capture) = &episode.recorded_run else { return Ok(None) };
        let Some(original) = self.originals.capture(capture)? else { return Ok(None) };
        let original = original.projection();
        let records: Vec<_> = original.records().iter().map(|row| &row.row().record).collect();
        let Some(run) = condition.recorded_run(original.source(), &records) else { return Ok(None) };
        let participants = named_by_records(original, [run])?;
        Ok(Some(Explanation { participants, ..Explanation::default() }))
    }

    /// Each deadlock has an incident of its own. `None` for every other incident, and if its record is gone.
    fn same_deadlocks(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Option<SameDeadlocks>> {
        if !episode.signal.is_deadlock() {
            return Ok(None);
        }
        let Some((original, position)) = self.originals.resolve(&episode.first)? else { return Ok(None) };
        let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
        let groups = deadlocks::groups_of_row(original, position, engine)?;
        let times = self.hours.map(|hours| deadlocks::times_until_row(original, position, engine, &hours.hours));
        Ok(Some(SameDeadlocks {
            key: capture_digest(&("same-deadlock-v1", &episode.scope.target.telemetry_id()?, groups))?,
            came_back: times.transpose()?.and_then(|times| times.sentence()),
        }))
    }

    /// Who changed the most rows around it. `None` if no later step found that, or if one of its two reads is gone.
    fn changed_most_rows(&self, episode: &DiagnosticEpisode) -> Result<Option<Explanation>> {
        let Some(counted) = &episode.counted_around else { return Ok(None) };
        let (before, after) = (self.counters_of(&counted.before)?, self.counters_of(&counted.after)?);
        let Some((before, after)) = before.zip(after) else { return Ok(None) };
        let most = episode.changed_most_rows(&after, [&before]).ok_or_else(|| locate_error!(invalid()))?;
        let Some(read) = self.originals.capture(&counted.after)? else { return Ok(None) };
        let sql = queries::shown_text(read.projection(), most.statement)?;
        of_changed_rows(&most, sql).map(Some)
    }

    fn counters_of(&self, capture: &DiagnosticCaptureRef) -> Result<Option<CounterIncidentFrame>> {
        let Some(capture) = self.originals.capture(capture)? else { return Ok(None) };
        let original = capture.projection();
        let rows = original.records();
        let receipts = (0..rows.len()).map(|position| original.reference(position)).collect::<Result<Vec<_>>>()?;
        let rows = receipts.iter().zip(rows).map(|(reference, row)| {
            let record = &row.row().record;
            DiagnosticOriginalRow { reference, record }
        });
        let evidence =
            DiagnosticOriginalEvidence::new(original.source(), original.original(), &rows.collect::<Vec<_>>())?;
        evidence.into_counter_frame().map(Some).ok_or_else(|| locate_error!(invalid()))
    }

    /// `None` if no read of the history has said more about this incident, or if it's gone.
    fn later_history(&self, episode: &DiagnosticEpisode, roster: &Roster) -> Result<Option<LaterHistory<'a>>> {
        let Some(read) = &episode.query_history else { return Ok(None) };
        let Some(original) = self.originals.capture(read)? else { return Ok(None) };
        let original = original.projection();
        let engine = roster.require(&original.source().target.engine())?;
        LaterHistory::of(engine, original)?.map(Some).ok_or_else(|| locate_error!(invalid()))
    }

    /// What was there when the incident opened, also if every later question found nothing: everybody whom the poll saw,
    /// or the statement that was measured.
    fn opening(&self, episode: &DiagnosticEpisode, roster: &Roster, texts: Texts<'_, '_>) -> Result<Opening> {
        let otherwise = match self.taking_part(episode, episode.opened_in(), roster, texts)? {
            PollSaid::Saw(poll) => {
                let (said, sentence) = poll.into_explanation();
                return Ok(Opening::Read(said, sentence));
            }
            PollSaid::NoRequest => Opening::Read(Box::default(), None),
            PollSaid::Gone => Opening::Gone,
        };
        if episode.signal.heavy_statement().is_none()
            // Its report has the whole hour, and names it with all its queries.
            && let Some(measured) = queries::of_incident(&self.originals, episode)?
        {
            let mut opening = Box::<Explanation>::default();
            opening.participants.add(measured)?;
            return Ok(Opening::Read(opening, None));
        }
        Ok(otherwise)
    }

    /// Nobody can use the poll that opened this incident. If the answer before this one doesn't have its beginning either,
    /// the first later poll that can be used takes that place, and the answer says so. That poll comes back, with the
    /// sentence about whom a wait for the same thing hit most often.
    fn begin_later<'e>(
        &self,
        episode: &'e DiagnosticEpisode,
        roster: &Roster,
        answers: &[ChainRead<'_, ActivityObservation>],
        answer: &mut Answer,
    ) -> Result<Option<(&'e DiagnosticEvidenceRef, Option<Message>)>> {
        if answer.case.begins_as_before(&episode.opened_in().capture_ref()) {
            return Ok(None);
        }
        for poll in later_polls(episode) {
            let texts = or_nothing(self.chain_read(episode.earlier_texts.as_ref()))?;
            let seen = self.taking_part(episode, poll, roster, (answers, texts));
            let Some(PollSaid::Saw(seen)) = answer.part(CasePart::SeenLater, seen)? else { continue };
            let at = seen.at.clone();
            let (said, sentence) = seen.into_explanation();
            if answer.add(CasePart::SeenLater, Ok(Some(*said)))? {
                answer.case.begins_later(&at);
                return Ok(Some((poll, sentence)));
            }
        }
        Ok(None)
    }

    /// Everybody whom a later poll of the incident saw. `None` if it is gone, or if it isn't about a request.
    fn seen_later(
        &self,
        episode: &DiagnosticEpisode,
        poll: &DiagnosticEvidenceRef,
        roster: &Roster,
    ) -> Result<Option<DerivedParticipants>> {
        Ok(match self.taking_part(episode, poll, roster, Texts::default())? {
            PollSaid::Saw(seen) => Some(seen.participants),
            PollSaid::Gone | PollSaid::NoRequest => None,
        })
    }

    /// Everybody whom this poll saw. The incident says which requests can show it. If many wait for the same thing or behind
    /// the same session, each poll can have another one of them. Nobody else can stand in for them.
    fn taking_part(
        &self,
        episode: &DiagnosticEpisode,
        seen_in: &DiagnosticEvidenceRef,
        roster: &Roster,
        (answers, earlier): Texts<'_, '_>,
    ) -> Result<PollSaid> {
        let Some((poll, position)) = self.originals.resolve(seen_in)? else { return Ok(PollSaid::Gone) };
        let TelemetryRecord::Activity(actor) = &poll.records()[position].row().record else {
            return Ok(PollSaid::NoRequest);
        };
        if !episode.can_be_shown_by(&actor.key) {
            return Err(locate_error!(invalid()));
        }
        let owner = roster.require(&poll.source().target.engine())?;
        let recorded = activity::recorded(poll)?;
        let frame = recorded.frame()?;
        let contended = episode.signal.contended();
        let contended = contended.as_ref();
        let &OwnPolicies { wait_rules, .. } = crate::own_policies(&owner.id());
        let gone = (episode.signal.asks_about_its_work()
            && culprit_checks::blocking::came_too_late(episode.issue.as_ref()))
        .then_some(&actor.key);
        let seen = SeenAt::from(&frame).with_answers(answers).with_earlier(earlier).with_wait_rules(wait_rules);
        let seen = seen.with_ended_request(gone);
        let participants = culprit_checks::blocking::taking_part(&seen, &actor.key, contended, owner.spec())?;
        let of_sessions = culprit_checks::blocking::about_poll(&participants, &frame.native().coverage);
        let of_memory = culprit_checks::blocking::about_query_memory(&seen, &actor.key);
        Ok(PollSaid::Saw(Box::new(SeenInPoll {
            at: frame.native().at.clone(),
            lacks: of_sessions.into_iter().chain(of_memory).collect(),
            hit_most_often: contended.and_then(|contended| culprit_checks::blocking::hit_most_often(&seen, contended)),
            participants,
        })))
    }

    /// What this capture brought back about the sessions that a poll had named.
    fn chain_read<'r>(
        &'r self,
        capture: Option<&'r DiagnosticCaptureRef>,
    ) -> Result<Option<ChainRead<'r, ActivityObservation>>> {
        let Some(capture) = capture else { return Ok(None) };
        let Some(read) = self.originals.capture(capture)? else { return Ok(None) };
        let read = read.projection();
        if let Some(wait) = read.source().original_lock_wait() {
            let Some(poll) = self.originals.capture(&wait)? else { return Ok(None) };
            let recorded = activity::recorded(poll.projection())?;
            let scope = read.source().own_scope().ok_or_else(|| locate_error!(invalid()))?;
            if !crate::telemetry::is_proven(scope, &recorded.frame()?, None)? {
                return Err(locate_error!(invalid()));
            }
        }
        if let Some(said) = read
            .source()
            .recorded_scope()
            .and_then(|fact| crate::facts::ask!(investigations, fact, |own| own.asked_texts(capture), None))
        {
            return Ok(Some(said));
        }
        let rows = read.records().iter().filter_map(|record| record.row().record.activity_observation()).collect();
        let found = read.source().observation.focused_blocking_result();
        Ok(found.map(|(point, result)| result.read(rows, &point.observed_until, capture)))
    }
}

/// What a capture says that isn't there or can't be used. Another part of the answer says why.
pub(super) fn or_nothing<T>(read: Result<Option<T>>) -> Result<Option<T>> {
    Ok(usable(read)?.unwrap_or_default())
}

/// The poll with the longest wait and the last one, if the incident didn't open with them.
fn later_polls(episode: &DiagnosticEpisode) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
    episode.peak.iter().chain([&episode.latest]).filter(move |poll| *poll != episode.opened_in())
}

/// How an incident's answer begins. Whether that poll can be used decides it, and not whom it names.
enum Opening {
    /// It was read. This stands, also if it names nobody who held up the request.
    Read(Box<Explanation>, Option<Message>),
    /// Nobody has it any more.
    Gone,
}

/// What became of one poll of an incident.
enum PollSaid {
    Saw(Box<SeenInPoll>),
    /// It can be read, and the row isn't about a request. A measured statement for example.
    NoRequest,
    /// Nobody has its row any more.
    Gone,
}

/// What one poll says about an incident.
struct SeenInPoll {
    at: String,
    participants: DerivedParticipants,
    /// What the server didn't show about them.
    lacks: Vec<Message>,
    /// Whom a wait for the same thing hit most often.
    hit_most_often: Option<Message>,
}

impl SeenInPoll {
    /// What an answer that begins with this poll says, with the sentence about whom the wait hit most often.
    fn into_explanation(self) -> (Box<Explanation>, Option<Message>) {
        let mut said = Box::new(Explanation { participants: self.participants, ..Explanation::default() });
        self.lacks.into_iter().for_each(|sentence| said.add_limitation(sentence));
        (said, self.hit_most_often)
    }
}

/// The trouble may still be there, so the answer keeps what to do about it. But nobody has seen all of how it went on.
fn say_what_is_left_open(episode: &DiagnosticEpisode, case: &mut CaseExplanation) {
    for said in culprit_checks::following::left_open(episode) {
        case.add_limitation(said);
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
    let SelectedReport { original, position, definitions, originals, .. } = selected;
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    match selected.input {
        ReportInput::Blocking(activity) => blocking_impl(&activity, engine),
        ReportInput::CurrentRequest => current_work(original, position, engine.owner(), engine.roster()),
        ReportInput::Native(report) => selected.explain_native(report, engine),
        ReportInput::Original(observation) => {
            // Whoever can't read the first one any more says so for the opening. Here only the comparison is missing.
            let first = (episode.first != episode.latest).then(|| originals.resolve(&episode.first).ok()).flatten();
            let opened = first.flatten().and_then(|(first, at)| first.records()[at].row().record.operational());
            let incident = OfIncident { responsible: episode.signal.declared().responsible, others, opened };
            observation.explain(original, position, engine, Some(incident))
        }
        ReportInput::Statement(opened) => {
            let history = episode.scope.population.history().ok_or_else(|| locate_error!(invalid()))?;
            let recorded = queries::Recorded { original, definitions, history };
            queries::of_hour(&recorded, opened, engine, episode.signal.declared().responsible, hour)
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
            let polls = hour.map(|hour| hour.polls).unwrap_or_default();
            queries::held_up(explanation, episode, engine.owner(), polls)
        }
    }
}

impl SelectedReport<'_, '_> {
    /// The ancestry check has already bound the report, focus and observation together
    /// through the native report owner. Select only the required report reader here.
    fn explain_native(&self, report: &EngineDiagnosis, engine: RetainedAccess<'_>) -> Result<Explanation> {
        use culprit_protocol::own_focus::ExplainsDiagnosis;
        let poll =
            if ExplainsDiagnosis::<crate::telemetry::CollectionDescription, ActivityObservation>::needs_poll(report) {
                self.poll()?
            } else {
                None
            };
        explain_diagnosis(report, self.original, self.position, poll, engine)
    }
}

fn explain_diagnosis(
    report: &EngineDiagnosis,
    original: &NativeProjection<'_>,
    position: usize,
    poll: Option<&NativeProjection<'_>>,
    engine: RetainedAccess<'_>,
) -> Result<Explanation> {
    use culprit_evidence::original_projection::state::CapturedRows;
    use culprit_protocol::own_focus::{DiagnosisRead, ExplainsDiagnosis};

    SingleSource::admit_original(original, engine.owner(), engine.roster())?;
    let rows = CapturedRows::<crate::Observation>::verified_receipts(original)
        .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))?;
    let activity = poll
        .filter(|_| {
            ExplainsDiagnosis::<crate::telemetry::CollectionDescription, ActivityObservation>::needs_poll(report)
        })
        .map(activity::recorded)
        .transpose()?;
    let frame = activity.as_ref().map(|activity| activity.frame()).transpose()?;
    let read = DiagnosisRead {
        source: original.source(),
        rows,
        position,
        read_complete: original.is_read_complete(),
        poll: frame.as_ref(),
        owner: engine.owner(),
        roster: engine.roster(),
    };
    report
        .explain(&read)
        .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))
}

#[cfg(any(test, feature = "test-support"))]
pub fn explain_diagnosis_in(
    report: &EngineDiagnosis,
    original: &NativeProjection<'_>,
    position: usize,
    poll: Option<&NativeProjection<'_>>,
    roster: &Roster,
) -> Result<Explanation> {
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    explain_diagnosis(report, original, position, poll, engine)
}

pub fn current_work(
    original: &NativeProjection<'_>,
    position: usize,
    owner: Engine,
    roster: &Roster,
) -> Result<Explanation> {
    let point = SingleSource::original(original, owner, roster)?.input.focused_point(position)?;
    let source = original.source();
    let report = crate::analysis::current_request_work::explain_recorded(
        source,
        std::slice::from_ref(point),
        original.is_read_complete(),
    )?;
    let asked = source.observation.current_request_work_result().and_then(|(_, result)| result.focus.as_deref());
    culprit_checks::views::current_request_work::incident(report, &point.key, asked)
        .map_err(|cause| crate::retained_synthesis::remap_integrity(&cause, |error| locate_error!(error)))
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
    let requests = crate::own_policies(&owner.id()).requests;
    closure.incident(report, owner.spec(), requests, |head, wait, lock| {
        crate::engines::incidents::focused_lock_guidance(&owner.id(), head, wait, lock)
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

/// What a row alone doesn't say about its incident.
struct OfIncident<'a> {
    /// Who can be responsible for it.
    responsible: Responsibility,
    /// The last answers about others of the same database or server.
    others: &'a [DerivedIncident],
    /// The row that opened it, if this is a later one.
    opened: Option<&'a crate::Observation>,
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
                    crate::engines::incidents::validate_dataset(
                        &source.target.engine(),
                        dataset,
                        record.operational(),
                    )?;
                    Self::Native(dataset)
                }
                _ => Self::Unavailable,
            }
        };
        culprit_evidence::original_projection::validate_native_records(source, records.iter().map(|row| row.row()))?;
        Ok(selected)
    }

    fn explain(
        self,
        original: &NativeProjection<'_>,
        position: usize,
        engine: RetainedAccess<'_>,
        incident: Option<OfIncident<'_>>,
    ) -> Result<Explanation> {
        match self {
            Self::Deadlock(event) => {
                let deadlocks = original.source().retained_deadlocks(engine.owner())?.deadlocks(event)?;
                culprit_checks::deadlocks::incident::retained(deadlocks, engine.owner(), &original.reference(position)?)
            }
            Self::Cleanup => {
                let report = crate::retained_synthesis::collected_resources::cleanup::from_original(original)?;
                culprit_evidence::original_projection::cleanup::incident(original, position, report)
            }
            Self::Failures(failed) => {
                let report = crate::retained_synthesis::collected_resources::native_failures_from_original(original)?;
                let [first, ..] = failed.as_slice() else { return Err(locate_error!(invalid())) };
                let mut said =
                    retained_failures::incident(first, report, engine.owner(), &original.reference(position)?)?;
                // The answer to a case of one database names it already.
                if original.source().target.database().is_none()
                    && let Some(database) = first.database
                {
                    said.claim(
                        DerivedClaimKind::Observed,
                        message!("view.native_failures.database", database = database),
                    );
                }
                let Some(OfIncident { responsible: rule, others, .. }) = incident else { return Ok(said) };
                let (owner, others) = (engine.owner(), others.iter().map(|other| &other.case.participants));
                of_failed_runs(said, &failed, owner.grammar(), owner.spec(), rule, others)
            }
            Self::Recorded => recorded(original, position),
            Self::Native(dataset) => {
                let opened = incident.and_then(|incident| incident.opened);
                crate::engines::incidents::explain_dataset(engine, dataset, (original, position), opened)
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
    let measured: Vec<_> = meaning.at_work.iter().filter_map(|run| run.measured.clone()).collect();
    let mut participants = named_by_records(original, meaning.at_work)?;
    if let Some(statement) = meaning.statement {
        let when = DerivedWhen::look(original.collected_until());
        participants.add(named_by_a_record(original, position, statement, None, when)?)?;
    }
    Ok(Explanation {
        participants,
        victim_summary: Some(meaning.title),
        claims: meaning.mechanism.into_iter().chain(measured).map(|said| (DerivedClaimKind::Observed, said)).collect(),
        action: Some(meaning.action),
        verify: Some(meaning.verify),
        context_evidence: beside.collect::<Result<_>>()?,
        limitations: meaning.limitations,
        ..Explanation::default()
    })
}

fn named_by_records(
    original: &NativeProjection<'_>,
    runs: impl IntoIterator<Item = RecordedRun>,
) -> Result<DerivedParticipants> {
    let entries =
        runs.into_iter().map(|RecordedRun { place, statement, client, started_at, ended_at, measured: _ }| {
            let when = DerivedWhen::measured(&started_at, &ended_at).ok_or_else(|| locate_error!(invalid()))?;
            named_by_a_record(original, place, statement, client, when)
        });
    Ok(DerivedParticipants { entries: entries.collect::<Result<_>>()?, ..DerivedParticipants::default() })
}

/// The statement in the row at `place`, with the link to the row that has its text.
fn named_by_a_record(
    original: &NativeProjection<'_>,
    place: usize,
    statement: MeantStatement,
    client: Option<ActivityClient>,
    when: DerivedWhen,
) -> Result<DerivedParticipant> {
    let defined = statement.text.as_ref().map(|(place, _)| original.reference(*place)).transpose()?;
    of_a_record(statement, original.reference(place)?, defined, client, when)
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
