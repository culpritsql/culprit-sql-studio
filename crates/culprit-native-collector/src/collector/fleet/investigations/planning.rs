//! Prepare bounded questions from retained native evidence. This module never opens a source or grants admission.

use super::{
    FOCUSED_COOLDOWN_SECONDS, RouteBindings,
    evidence::{ExecutionAdmissionStatus, evidence_unavailable, verify_execution_admission},
    refusals::without_answer,
    round_time::Round,
    routes::{PlanningPosition, PlanningQuestionCursor, RouteBinding},
    unreached::patience,
};
use crate::collector::delivery::recovery::{RecoveryStore, unreachable};
use crate::collector::diagnostics::{
    Rejected, close_general_question, leave_unasked, lose_question, record_investigation, resolve_evidence, rule_broken,
};
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission_state::{FocusedJob, LiveRequest};
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::outbox::DiagnosticInput;
use crate::collector::outbox::Outbox;
use culprit_collector::failing::{Failed, Fate, Piece, Stage, is_its_own, rule_of};
use culprit_core::telemetry::*;
use culprit_model::ComponentVersion;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_model::{Error, ErrorCode, ErrorDetail, OriginalDigest, Result};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::{Asks, recipe_catalog_is_valid};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, SourceWorkState,
    capture_digest, capture_id,
    collector_fleet::{DiagnosticAnalysisIssue, MAX_FLEET_TARGETS},
    diagnostic_revision::RevisionEpisode,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
mod source_reads;
mod starts;

const MAX_CHECKPOINTS_PER_PASS: usize = 8;
const MAX_EPISODES_PER_PASS: usize = 128;
const MAX_QUESTIONS_PER_PASS: usize = 8;
/// The closed primary roster has at most two questions for one fixed incident signal. Source questions have
/// their own unique finite slots. This bounds settled metadata; it grants neither a route nor native work.
pub(in crate::collector::fleet) const MAX_PRIMARY_STAGES_PER_EPISODE: usize = 2;

pub(super) struct PreparedInvestigation {
    pub intent: DiagnosticInvestigationIntent,
    pub job: FocusedJob,
    pub route_revision: String,
    /// Whoever counts the tries of this question knows it by this name.
    pub piece: String,
    /// None if its incident doesn't say that it waits for its turn.
    pub note: Option<QuestionNote>,
    /// It had a try without an answer, and a lookup beside it has had none yet.
    gives_way: bool,
}

/// Where an incident says why nobody asks one of its questions.
pub(super) struct QuestionNote {
    sample: DiagnosticCaptureRef,
    episode: Box<DiagnosticEpisode>,
    followup: Option<SourceReadFocus>,
}

impl QuestionNote {
    pub async fn say(&self, outbox: &mut Outbox, issue: DiagnosticAnalysisIssue) -> Result<bool> {
        leave_unasked(outbox, &self.sample, &self.episode, self.followup.as_ref(), issue).await
    }
}

/// Whether a lookup goes beside this question that the connection offers and that has had no turn yet.
pub(super) async fn owes_a_lookup(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &FleetJournal,
    (target, binding): (&FleetTarget, &RouteBinding),
    intent: &DiagnosticInvestigationIntent,
    episode: &DiagnosticEpisode,
) -> Result<bool> {
    for (lookup, stage) in intent.lookups(episode)? {
        let is_offered = select_route(backend, target, &binding.revision, &lookup).is_ok();
        if is_offered && journal.focused_stage(&stage).await?.is_none() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why nobody asks a question now.
#[derive(Clone, Debug)]
enum Unasked {
    /// There is nothing to ask, or a later round can tell more.
    NotNow,
    /// Its engine declares that what opened the incident is the whole story.
    NothingToAsk,
    /// As things are, it can't be asked. Its incident says why.
    Never(DiagnosticAnalysisIssue),
    Failed(Rejected),
}

/// Whoever doesn't say that the question breaks a rule means a failure, and that is about more than this question.
impl From<Error> for Unasked {
    fn from(error: Error) -> Self {
        Rejected::from(error).into()
    }
}
impl From<Rejected> for Unasked {
    fn from(rejected: Rejected) -> Self {
        Self::Failed(rejected)
    }
}

type Planned<T> = std::result::Result<T, Unasked>;

struct EvidencePlanner<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &'a FleetJournal,
    recovery: Option<&'a dyn RecoveryStore<NativeRange>>,
    round: &'a Round,
    polls: BTreeMap<OriginalDigest, Box<DiagnosticInput>>,
    execution_owners: BTreeMap<String, SourceReadExecutionScope>,
}

#[derive(Clone)]
struct SelectedRoute {
    recipe: RecipeDescriptor,
    component: ComponentVersion,
    revision: String,
}

#[derive(Clone, Debug, PartialEq)]
enum EpisodeQuestion<'a> {
    Primary(RecipeSelector),
    Followup(&'a SourceReadStage),
}

/// What a reason in an incident is about. All its general questions share the one of the incident itself.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ReasonFor<'a> {
    Incident,
    Followup(&'a SourceReadFocus),
}

impl<'a> ReasonFor<'a> {
    fn followup(self) -> Option<&'a SourceReadFocus> {
        match self {
            Self::Incident => None,
            Self::Followup(focus) => Some(focus),
        }
    }

    fn key(self, episode: &DiagnosticEpisode) -> Result<String> {
        capture_id(&(&episode.id, self.followup()))
    }
}

impl<'a> EpisodeQuestion<'a> {
    /// What its incident says about it.
    fn issue<'b>(&'b self, episode: &'b DiagnosticEpisode) -> Option<&'b DiagnosticAnalysisIssue> {
        match self {
            Self::Primary(selector) if selector.is_preliminary() => None,
            Self::Primary(_) => episode.issue.as_ref(),
            Self::Followup(stage) => stage.state.issue(),
        }
    }

    /// A preliminary lookup has its own receipt. Its failure cannot close the primary question.
    fn reason_for(&self) -> Option<ReasonFor<'a>> {
        match self {
            Self::Primary(selector) if selector.is_preliminary() => None,
            Self::Primary(_) => Some(ReasonFor::Incident),
            Self::Followup(stage) => Some(ReasonFor::Followup(&stage.focus)),
        }
    }

    fn note(&self, sample: &DiagnosticCaptureRef, episode: &DiagnosticEpisode) -> Option<QuestionNote> {
        let followup = self.reason_for()?.followup().cloned();
        Some(QuestionNote { sample: sample.clone(), episode: Box::new(episode.clone()), followup })
    }

    fn selector(&self) -> RecipeSelector {
        match self {
            Self::Primary(selector) => selector.clone(),
            Self::Followup(stage) => stage.focus.question.selector(),
        }
    }

    fn piece(&self, target: &str, episode: &DiagnosticEpisode) -> Result<String> {
        match self {
            Self::Primary(selector) => piece_of(target, &episode.id, None, selector),
            Self::Followup(stage) => piece_of(target, &episode.id, Some(&stage.focus), &self.selector()),
        }
    }
}

/// The name of a question for whoever counts its tries. It stays the same from poll to poll. Two connections can lead to
/// the same database, and one of them may work.
fn piece_of(
    target: &str,
    episode: &str,
    followup: Option<&SourceReadFocus>,
    selector: &RecipeSelector,
) -> Result<String> {
    match followup {
        Some(focus) => capture_digest(&(target, focus.stage_key(episode)?)),
        None => capture_digest(&(target, episode, selector)),
    }
}

/// A saved question has the name that it was planned with.
pub(super) fn saved_piece(target: &str, intent: &DiagnosticInvestigationIntent) -> Result<String> {
    let followup = match &intent.focus {
        DiagnosticFocus::SourceRead { focus } => Some(focus.as_ref()),
        _ => None,
    };
    piece_of(target, &intent.episode_id, followup, &intent.focus.selector())
}

/// A question that somebody tries to ask, for whoever counts its tries.
pub(super) struct Tried<'a> {
    pub piece: &'a str,
    pub connection: &'a str,
    pub server: &'a CollectionTarget,
    pub incident: &'a str,
}

impl Tried<'_> {
    /// It rests longer after each try while the others go on. Returns what its incident says about it after the last one.
    pub async fn failed(&self, outbox: &Outbox, rejected: Rejected) -> Result<Option<DiagnosticAnalysisIssue>> {
        match rejected {
            Rejected::Rule(error) => {
                lose_question(outbox, self.connection, self.server, self.incident, &error);
                self.counts(outbox, &error, true).await
            }
            Rejected::Failed(error) if is_its_own(&error) => self.counts(outbox, &error, false).await,
            Rejected::Failed(error) => Err(error),
        }
    }

    /// The same for a try whose refusal is counted already.
    pub async fn counts(
        &self,
        outbox: &Outbox,
        error: &Error,
        is_own_fault: bool,
    ) -> Result<Option<DiagnosticAnalysisIssue>> {
        let connection = Some(self.connection);
        let failed = Failed { connection, is_own_fault, ..Failed::new(Stage::Questions, self.piece) };
        Ok(match outbox.records().failed(failed, error).await? {
            Fate::GivenUp { failures: tries } => Some(DiagnosticAnalysisIssue::GivenUp { rule: rule_of(error), tries }),
            Fate::Rests { .. } => None,
        })
    }
}

/// The idle round over every saved incident. It goes on where the last one stopped.
pub(super) async fn prepare(
    questions: Questions<'_>,
    outbox: &mut Outbox,
    cancellation: &CancellationToken,
) -> Result<Vec<PreparedInvestigation>> {
    if cancellation.is_cancelled() {
        return Ok(Vec::new());
    }
    if questions.targets.len() > MAX_FLEET_TARGETS {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let (time, round) = (&questions.bindings.search_time, questions.evidence.round);
    let work = Box::pin(bounded(questions, outbox));
    match time.run(round, cancellation, work).await {
        Ok(_) if cancellation.is_cancelled() => Ok(Vec::new()),
        result => result,
    }
}

/// The incidents of the database that was just read. The newest wait goes first, because it can be over in seconds, and
/// then what has been slow for longest. This round remembers no place, so it begins with the newest wait again each time.
/// The search over all incidents goes on where it stopped, and it comes to those that never had their turn here.
pub(super) async fn after_read(
    mut round: Questions<'_>,
    outbox: &mut Outbox,
    checkpoint: &DiagnosticCheckpoint,
    queued: &BTreeSet<String>,
) -> Result<Vec<PreparedInvestigation>> {
    let binding = round.targets.first().and_then(|target| round.bindings.get(&target.id));
    let live = |episode: &&DiagnosticEpisode| {
        // What no poll shows was seen once, and nothing tells whether it goes on. An incident from before the server
        // restarted says so.
        let current = episode.lifecycle == DiagnosticLifecycle::Active
            || episode.signal.seen_by_read().is_some()
            || binding.is_some_and(|binding| !binding.matches_episode(episode));
        let owes = episode.signal.activity_key().is_some() && !episode.has_answer() || episode.owes_live_question();
        current && owes && !queued.contains(&episode.id)
    };
    let mut episodes = checkpoint.episodes.iter().filter(live).collect::<Vec<_>>();
    episodes.sort_by_key(|episode| {
        let (slow, seen) = (episode.signal.is_only_slow(), episode.first_seen_at.datetime());
        (slow, slow.then_some(seen), Reverse(seen))
    });
    for episode in episodes {
        if round.is_over() || !round.ask(outbox, &checkpoint.input, episode, None).await? {
            break;
        }
    }
    Ok(round.prepared)
}

async fn bounded(mut round: Questions<'_>, outbox: &mut Outbox) -> Result<Vec<PreparedInvestigation>> {
    let bindings = round.bindings;
    let mut place = bindings.planning_position();
    let mut scanned = 0;
    for _ in 0..MAX_CHECKPOINTS_PER_PASS {
        if round.is_stopped() {
            break;
        }
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, place.checkpoint.as_deref(), 1).await?;
        let Some(checkpoint) = page.checkpoints.first() else {
            bindings.set_planning_position(PlanningPosition::default());
            break;
        };
        while place.episode < checkpoint.episodes.len() {
            if round.is_over() || scanned == MAX_EPISODES_PER_PASS {
                return Ok(round.prepared);
            }
            scanned += 1;
            let episode = &checkpoint.episodes[place.episode];
            if !round.ask(outbox, &checkpoint.input, episode, Some(&mut place)).await? || round.is_stopped() {
                return Ok(round.prepared);
            }
            place = PlanningPosition::at_episode(place.checkpoint, place.episode + 1);
            bindings.set_planning_position(place.clone());
            tokio::task::yield_now().await;
        }
        place = PlanningPosition::at_episode(page.next_cursor, 0);
        bindings.set_planning_position(place.clone());
        if place.checkpoint.is_none() {
            break;
        }
    }
    Ok(round.prepared)
}

/// The questions of one round, within its limit.
pub(super) struct Questions<'a> {
    evidence: EvidencePlanner<'a>,
    targets: &'a [FleetTarget],
    bindings: &'a RouteBindings,
    /// Since the fleet started.
    now: Duration,
    routes: BTreeMap<(String, Vec<u8>), Planned<SelectedRoute>>,
    populations: BTreeSet<String>,
    seen: BTreeSet<String>,
    questions: usize,
    prepared: Vec<PreparedInvestigation>,
}

impl<'a> Questions<'a> {
    pub(super) fn new(
        backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &'a FleetJournal,
        recovery: Option<&'a dyn RecoveryStore<NativeRange>>,
        targets: &'a [FleetTarget],
        bindings: &'a RouteBindings,
        round: &'a Round,
        now: Duration,
    ) -> Self {
        Self {
            evidence: EvidencePlanner {
                backend,
                journal,
                recovery,
                round,
                polls: BTreeMap::new(),
                execution_owners: BTreeMap::new(),
            },
            targets,
            bindings,
            now,
            routes: BTreeMap::new(),
            populations: BTreeSet::new(),
            seen: BTreeSet::new(),
            questions: 0,
            prepared: Vec::new(),
        }
    }

    fn is_stopped(&self) -> bool {
        self.evidence.round.stopped.is_cancelled()
    }

    fn is_over(&self) -> bool {
        self.is_stopped() || self.questions == MAX_QUESTIONS_PER_PASS
    }

    /// Prepares the first question that can be asked about this incident. False when the round ended before that was
    /// known. A round that goes on later keeps its place. The question that the time wasn't enough for comes first then,
    /// with twice the time. Otherwise a quick one after it would cut the time again, and it would never be known. One that
    /// waited for the archive gets no more time, so the others don't wait behind it.
    async fn ask(
        &mut self,
        outbox: &mut Outbox,
        sample: &DiagnosticCaptureRef,
        episode: &DiagnosticEpisode,
        mut place: Option<&mut PlanningPosition>,
    ) -> Result<bool> {
        let (primary, too_many) = within_room(episode.primary_questions());
        if let (Some(error), Some(target)) = (too_many, self.targets.first()) {
            lose_question(outbox, &target.connection, &episode.scope.target, &episode.id, &error);
        }
        let available = possible_questions(episode, primary);
        if !episode.has_owed_question() || available.is_empty() {
            return Ok(true);
        }
        let selectors = available.iter().map(|question| question.selector()).collect::<Vec<_>>();
        let (resume_target, resume_question) =
            place.as_deref().map_or((0, None), |place| (place.target, place.question.clone()));
        let resume_offset = resume_question.as_ref().map_or(0, |cursor| cursor.offset(episode, &selectors));
        // Two general questions share one reason, and two connections can lead to the same database. The first reason that
        // a search finds stays, also when the search goes on in a later round.
        let done = if resume_target == 0 { resume_offset } else { available.len() };
        let lasts = |question: &&EpisodeQuestion<'_>| {
            question.issue(episode).is_some_and(DiagnosticAnalysisIssue::outlasts_polls)
        };
        let mut said =
            available.iter().take(done).filter(lasts).filter_map(EpisodeQuestion::reason_for).collect::<Vec<_>>();
        let (targets, bindings) = (self.targets, self.bindings);
        let mut selected_resources = BTreeSet::new();
        let mut goes_last = None;
        // An earlier part of this search found a way there.
        let mut is_reached = resume_target > 0 || resume_question.is_some();
        for (target_index, target) in targets.iter().enumerate().skip(resume_target) {
            if self.is_over() {
                return Ok(false);
            }
            let Some(binding) =
                bindings.get(&target.id).filter(|binding| binding.observed_after(episode.last_seen_at.as_str()))
            else {
                continue;
            };
            if !binding.matches_episode(episode) {
                if self.has_lost_its_server(outbox, target, episode, binding).await? {
                    for question in &available {
                        let issue = DiagnosticAnalysisIssue::SourceChanged;
                        self.explain(outbox, sample, target, episode, question, issue, &mut said).await?;
                    }
                }
                continue;
            }
            let resource = binding.budget(self.evidence.backend, target).and_then(|budget| {
                budget.map(|_| binding.source.target.telemetry_id()).transpose().map_err(Rejected::Rule)
            });
            if !matches!(resource, Ok(None)) {
                is_reached = true;
                bindings.unreached.ends(&episode.id);
            }
            // Every question to this connection breaks the same rule. Another one may still lead to the same database.
            let refused = match resource {
                Ok(Some(resource)) => {
                    if !selected_resources.insert(resource) {
                        continue;
                    }
                    None
                }
                Ok(None) => continue,
                Err(error) => Some(error),
            };
            let question_offset = if target_index == resume_target { resume_offset } else { 0 };
            for question in available.iter().skip(question_offset) {
                if self.is_over() {
                    return Ok(false);
                }
                let (piece, records) = (question.piece(&target.id, episode)?, outbox.records());
                if let Some(Piece { rule, failures: tries, .. }) = records.given_up(Stage::Questions, &piece) {
                    // The incident may have had no room or no sample for the reason when the last try failed.
                    let issue = DiagnosticAnalysisIssue::GivenUp { rule, tries };
                    self.explain(outbox, sample, target, episode, question, issue, &mut said).await?;
                    continue;
                }
                if records.waits(Stage::Questions, &piece) {
                    continue;
                }
                // Each inspected question pays before metadata or recovery work. The cursor only ensures
                // fairness; native identity and admission are always checked again through their owners.
                self.questions += 1;
                let before = place.as_deref().cloned();
                if let Some(place) = place.as_deref_mut() {
                    place.target = target_index;
                    place.question = Some(PlanningQuestionCursor::after(episode, question.selector()));
                    bindings.set_planning_position(place.clone());
                }
                let asked = match &refused {
                    Some(error) => Err(Unasked::Failed(error.clone())),
                    None => self.can_ask(outbox, (target, binding), episode, question, &piece).await,
                };
                match asked {
                    // An incident has one question in work at a time, so its others go first.
                    Ok(candidate) if candidate.job.refused_before || candidate.gives_way => {
                        goes_last = goes_last.or(Some(candidate))
                    }
                    Ok(mut candidate) => {
                        candidate.note = question.note(sample, episode);
                        self.prepared.push(candidate);
                        self.evidence.round.finished_one();
                        return Ok(true);
                    }
                    Err(Unasked::NotNow) => {}
                    Err(Unasked::NothingToAsk) => {
                        if close_general_question(outbox, sample, episode).await? {
                            self.evidence.round.finished_one();
                        }
                    }
                    Err(Unasked::Never(issue)) => {
                        self.explain(outbox, sample, target, episode, question, issue, &mut said).await?;
                    }
                    Err(Unasked::Failed(error)) => {
                        let (connection, server) = (&target.connection, &binding.source.target);
                        let tried = Tried { piece: &piece, connection, server, incident: &episode.id };
                        // The other questions go on. After its last try, the incident says that nobody could ask this one.
                        if let Some(issue) = tried.failed(outbox, error).await? {
                            self.explain(outbox, sample, target, episode, question, issue, &mut said).await?;
                        }
                    }
                }
                if self.is_stopped() {
                    let before = before.filter(|_| !self.evidence.round.gave_the_archive_up());
                    if let (Some(place), Some(before)) = (place.as_deref_mut(), before) {
                        bindings.set_planning_position(before.clone());
                        *place = before;
                    }
                    return Ok(false);
                }
                // One that can't be asked comes up again in the next round, so only a reason that is new is progress.
            }
            if let Some(place) = place.as_deref_mut() {
                place.target = target_index + 1;
                place.question = None;
                bindings.set_planning_position(place.clone());
            }
            // One saved route owns each physical resource question. Refusal never probes its aliases.
        }
        if let Some(candidate) = goes_last {
            self.prepared.push(candidate);
            self.evidence.round.finished_one();
        }
        // Only the search looks at every connection.
        if place.is_some() && !is_reached {
            self.explain_silence(outbox, sample, episode, &available, said).await?;
        }
        Ok(true)
    }

    /// Whether the server run that this incident comes from can't be asked any more. After a restart nothing of it is
    /// left. If another server answers on the incident's own connection, only that connection could have led back.
    async fn has_lost_its_server(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
    ) -> Result<bool> {
        let Ok(current) = binding.source.diagnostic_scope() else { return Ok(false) };
        if episode.signal.activity_key().is_none()
            || !current.follows_sessions()
            || !current.target.same_resource(&episode.scope.target)
        {
            return Ok(false);
        }
        if current.partition.same_member(&episode.scope.partition) {
            let (now, then) = (&current.native_epoch, &episode.scope.native_epoch);
            // What a restart doesn't end is there again in the next poll, and that one can be asked about.
            let is_another_run = now.is_some() && then.is_some() && now != then;
            return Ok(is_another_run && !episode.history().is_known_in(&current));
        }
        if self.bindings.leads_to(&episode.scope.partition) {
            return Ok(false);
        }
        let latest = episode.latest.capture_ref();
        let seen = outbox.hold_diagnostic_input(&latest, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        Ok(seen.is_some_and(|seen| seen.connection == target.connection))
    }

    async fn can_ask(
        &mut self,
        outbox: &mut Outbox,
        (target, binding): (&FleetTarget, &RouteBinding),
        episode: &DiagnosticEpisode,
        question: &EpisodeQuestion<'_>,
        piece: &str,
    ) -> Planned<PreparedInvestigation> {
        let journal = self.evidence.journal;
        let requested = question.selector();
        if question.reason_for() == Some(ReasonFor::Incident) && self.declared(target, episode)? == Asks::OwnReport {
            return Err(Unasked::NothingToAsk);
        }
        self.declared_route(target, binding, episode, &requested)?;
        if let EpisodeQuestion::Followup(stage) = question
            && matches!(
                journal.focused_stage(&stage.key(&episode.id).map_err(Rejected::Rule)?).await?,
                Some(FocusedStage::Outstanding | FocusedStage::Completed)
            )
        {
            return Err(Unasked::NotNow);
        }
        let population_stage = if requested.requires_original_population() {
            let stage = requested
                .population_stage_key(&episode.first.capture_ref(), &binding.source.target)
                .map_err(Rejected::Rule)?;
            // It gets one chance for all incidents of its poll, whatever comes of it. Their other questions follow.
            if self.populations.contains(&stage) || journal.focused_stage(&stage).await?.is_some() {
                return Err(Unasked::NotNow);
            }
            Some(stage)
        } else {
            None
        };
        let focus = self.evidence.focus(outbox, target, episode, binding, question.clone()).await?;
        let route = self.declared_route(target, binding, episode, &focus.selector())?;
        let (intent, mut job) = self.evidence.question(outbox, target, &route, episode, binding, *focus).await?;
        if let Some(issue) = self.bindings.refusal(&job).cloned() {
            if population_stage.is_none() {
                return Err(Unasked::Never(issue));
            }
            if episode.investigation_event.is_none() {
                // The incident's state belongs to its general question, so its history says once what is missing.
                let outcome = without_answer(issue);
                let event =
                    intent.record_attempt(None, SourceWorkState::NotStarted, outcome).map_err(Rejected::Rule)?;
                record_investigation(outbox, event).await?;
            }
            return Err(Unasked::NotNow);
        }
        // A trigger without its own original token cannot consume a valid sibling's population.
        self.populations.extend(population_stage);
        if !self.seen.insert(intent.episode_stage_key().map_err(Rejected::Rule)?) {
            return Err(Unasked::NotNow);
        }
        if self.bindings.was_refused(&job) {
            job = job.asked_again_after_a_refusal();
        }
        let gives_way = owes_a_lookup(self.evidence.backend, journal, (target, binding), &intent, episode).await?
            && matches!(
                journal.focused_stage(&intent.episode_stage_key().map_err(Rejected::Rule)?).await?,
                Some(FocusedStage::Cancelled { .. })
            );
        let (route_revision, piece) = (route.revision, piece.to_owned());
        Ok(PreparedInvestigation { intent, job, route_revision, piece, note: None, gives_way })
    }

    /// Says once in a search why this connection can't ask the question.
    #[allow(clippy::too_many_arguments)]
    async fn explain<'b>(
        &self,
        outbox: &mut Outbox,
        sample: &DiagnosticCaptureRef,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        question: &EpisodeQuestion<'b>,
        issue: DiagnosticAnalysisIssue,
        said: &mut Vec<ReasonFor<'b>>,
    ) -> Result<()> {
        let Some(about) = question.reason_for().filter(|about| !said.contains(about)) else { return Ok(()) };
        let (key, known) = (about.key(episode)?, question.issue(episode));
        if known.is_some_and(DiagnosticAnalysisIssue::outlasts_polls) && !self.bindings.gave_reason(&key, &target.id) {
            return Ok(());
        }
        said.push(about);
        let is_known = known == Some(&issue);
        if leave_unasked(outbox, sample, episode, about.followup(), issue).await? {
            self.evidence.round.finished_one();
        } else if !is_known {
            return Ok(());
        }
        self.bindings.remember_who_gave(key, &target.id);
        Ok(())
    }

    /// Says that there was nobody to ask, once that has lasted. A reason that a connection gave says more.
    async fn explain_silence<'b>(
        &self,
        outbox: &mut Outbox,
        sample: &DiagnosticCaptureRef,
        episode: &DiagnosticEpisode,
        questions: &[EpisodeQuestion<'b>],
        mut said: Vec<ReasonFor<'b>>,
    ) -> Result<()> {
        let is_open = |question: &&EpisodeQuestion<'_>| {
            !question.issue(episode).is_some_and(DiagnosticAnalysisIssue::outlasts_polls)
        };
        let mut open = questions.iter().filter(is_open).filter_map(EpisodeQuestion::reason_for).collect::<Vec<_>>();
        open.retain(|about| !said.contains(about));
        let long = patience(self.targets, &episode.scope);
        if open.is_empty() || !self.bindings.unreached.lasts(&episode.id, self.now, long) {
            return Ok(());
        }
        for about in open {
            // Two general questions share one reason.
            if said.contains(&about) {
                continue;
            }
            said.push(about);
            if leave_unasked(outbox, sample, episode, about.followup(), DiagnosticAnalysisIssue::NoRoute).await? {
                self.evidence.round.finished_one();
                self.bindings.forget_who_gave(&about.key(episode)?);
            }
        }
        Ok(())
    }

    /// A case asks only what its engine has declared for it. So the declaration can't miss a question that is asked.
    fn declared_route(
        &mut self,
        target: &FleetTarget,
        binding: &RouteBinding,
        episode: &DiagnosticEpisode,
        selector: &RecipeSelector,
    ) -> Planned<SelectedRoute> {
        let route = self.route(target, binding, selector)?;
        if !self.declared(target, episode)?.includes(&route.recipe.id) {
            return Err(Unasked::Never(DiagnosticAnalysisIssue::Unsupported));
        }
        Ok(route)
    }

    fn declared(&self, target: &FleetTarget, episode: &DiagnosticEpisode) -> Planned<Asks> {
        let asks = metadata(self.evidence.backend.asks(&target.connection, episode.trigger()))?;
        asks.ok_or(Unasked::Never(DiagnosticAnalysisIssue::Unsupported))
    }

    fn route(
        &mut self,
        target: &FleetTarget,
        binding: &RouteBinding,
        selector: &RecipeSelector,
    ) -> Planned<SelectedRoute> {
        let key = route_key(target, selector).map_err(Rejected::Rule)?;
        let select = || select_route(self.evidence.backend, target, &binding.revision, selector);
        self.routes.entry(key).or_insert_with(select).clone()
    }
}

/// The general questions come first, except when a follow-up can't wait for them.
fn possible_questions(episode: &DiagnosticEpisode, primary: Vec<RecipeSelector>) -> Vec<EpisodeQuestion<'_>> {
    let engine = episode.scope.target.engine();
    let (urgent, others): (Vec<_>, Vec<_>) = episode
        .source_read_admission_order()
        .into_iter()
        .partition(|stage| stage.focus.question.is_urgent(engine.clone()));
    let primary = primary.into_iter().map(EpisodeQuestion::Primary);
    urgent
        .into_iter()
        .map(EpisodeQuestion::Followup)
        .chain(primary)
        .chain(others.into_iter().map(EpisodeQuestion::Followup))
        .collect()
}

/// An incident has room for only so many general questions. If its engine names more, the first ones stay, and the error
/// says that some are never asked.
fn within_room(mut primary: Vec<RecipeSelector>) -> (Vec<RecipeSelector>, Option<Error>) {
    let too_many = primary.len() > MAX_PRIMARY_STAGES_PER_EPISODE;
    primary.truncate(MAX_PRIMARY_STAGES_PER_EPISODE);
    let error = || locate_error!(DeliveryProblem::Capacity.error(), "investigation.primary_questions");
    (primary, too_many.then(error))
}

fn route_key(target: &FleetTarget, selector: &RecipeSelector) -> Result<(String, Vec<u8>)> {
    Ok((
        target.id.clone(),
        serde_json::to_vec(selector).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    ))
}

/// An invalid catalog doesn't tell which question may be asked.
pub(super) fn check_catalog(recipes: &[RecipeDescriptor]) -> Result<()> {
    if recipe_catalog_is_valid(recipes) {
        return Ok(());
    }
    Err(locate_error!(CollectionStop::InvalidPage.error(), "investigation.catalog"))
}

fn select_route(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    target: &FleetTarget,
    revision: &str,
    selector: &RecipeSelector,
) -> Planned<SelectedRoute> {
    use DiagnosticAnalysisIssue::{CostUnqualified, Unsupported};
    // The next poll finds out where a changed connection leads.
    if metadata(backend.route_revision(&target.connection))?.flatten().as_deref() != Some(revision) {
        return Err(Unasked::NotNow);
    }
    let recipes = metadata(backend.telemetry_recipes(&target.connection))?.ok_or(Unasked::Never(Unsupported))?;
    check_catalog(&recipes).map_err(Rejected::Rule)?;
    let (unapproved, mut approved): (Vec<_>, Vec<_>) = recipes
        .into_iter()
        .filter(|recipe| {
            recipe.purpose.serves(RecipePurpose::Investigation)
                && recipe.selector == *selector
                && recipe.subjects.iter().any(|subject| subject.accepts(&target.subject))
        })
        .partition(|recipe| matches!(recipe.admission, RecipeAdmission::Unqualified));
    if approved.is_empty() {
        return Err(Unasked::Never(if unapproved.is_empty() { Unsupported } else { CostUnqualified }));
    }
    let recipe = approved.swap_remove(0);
    let component = metadata(backend.qualification_component(&target.connection))?.flatten();
    let component = component.filter(|component| recipe.admission.matches_component(component));
    let component = component.ok_or(Unasked::Never(CostUnqualified))?;
    Ok(SelectedRoute { recipe, component, revision: revision.into() })
}

/// What was read before, for a question that needs it. An archive that doesn't answer is asked again in a later round.
fn resolved<T>(read: Result<Option<T>>) -> Planned<T> {
    match read {
        Ok(found) => found.ok_or(Unasked::NotNow),
        Err(error) if unreachable(&error) => Err(Unasked::NotNow),
        Err(error) if evidence_unavailable(&error) => Err(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable)),
        Err(error) => Err(error.into()),
    }
}

impl EvidencePlanner<'_> {
    /// The row that a question is about.
    async fn original(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        reference: &DiagnosticEvidenceRef,
    ) -> Planned<(CollectionDescription, ExportedRecord)> {
        resolved(resolve_evidence(outbox, &target.connection, reference, self.recovery, self.round).await)
    }

    /// Only the connection that recorded an original may ask about it. Without the proof the queue refuses the read, and
    /// would refuse it every time.
    async fn require_proof(
        &self,
        outbox: &Outbox,
        target: &FleetTarget,
        intent: &DiagnosticInvestigationIntent,
    ) -> Planned<()> {
        let Some(saved) = metadata(self.backend.saved_connection(&target.connection))?.flatten() else {
            return Ok(());
        };
        let budget = intent.qualification.budget().clone();
        let selection = intent.selection().map_err(Rejected::Rule)?;
        let request = CollectionRequest { subject: intent.subject(), selection, budget };
        match outbox.recorded_by(&request, &saved).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Unasked::Never(DiagnosticAnalysisIssue::ConnectionUnproven)),
            Err(error) if evidence_unavailable(&error) => {
                Err(Unasked::Never(DiagnosticAnalysisIssue::EvidenceUnavailable))
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn question(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        route: &SelectedRoute,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        focus: DiagnosticFocus,
    ) -> Planned<(DiagnosticInvestigationIntent, FocusedJob)> {
        use DiagnosticAnalysisIssue::{
            CostUnqualified, EvidenceUnavailable, PolicyChanged, SourceChanged, Unsupported,
        };
        let budget = binding.budget(self.backend, target)?.ok_or(Unasked::Never(PolicyChanged))?;
        let proposed = if let DiagnosticFocus::SourceRead { focus } = focus {
            let execution = self
                .execution_owners
                .get(&focus.key().map_err(Rejected::Rule)?)
                .ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?;
            DiagnosticInvestigationIntent::new_source_read(
                episode,
                &route.recipe,
                *focus,
                execution.clone(),
                &route.component,
                &budget,
            )
        } else if let Some(owner) = &binding.shared_owner {
            let (owner_source, owner_row) = self.original(outbox, target, owner).await?;
            if owner_source != binding.source {
                return Err(rule_broken!(DeliveryProblem::Integrity.error()).into());
            }
            DiagnosticInvestigationIntent::new_shared(
                episode,
                &route.recipe,
                focus,
                &route.component,
                &budget,
                DiagnosticSharedOwner { source: &owner_source, row: &owner_row, reference: owner },
            )
        } else {
            DiagnosticInvestigationIntent::new(episode, &route.recipe, focus, &route.component, &budget)
        };
        // The read is approved for other limits or for another kind of server.
        let intent = proposed.map_err(|_| Unasked::Never(CostUnqualified))?;
        if !binding.matches_scope(intent.qualification.scope()) {
            return Err(Unasked::Never(SourceChanged));
        }
        // Two files, so a slow disk needs no longer for both than for one.
        let stage = intent.episode_stage_key().map_err(Rejected::Rule)?;
        let (stage, proof) =
            tokio::join!(self.journal.focused_stage(&stage), self.require_proof(outbox, target, &intent));
        match stage? {
            Some(FocusedStage::Outstanding | FocusedStage::Completed) => return Err(Unasked::NotNow),
            // A preliminary read gets one turn per stage. Recording a failure changes the
            // incident revision and hence the intent key, but it does not buy another turn.
            Some(FocusedStage::Cancelled { .. }) if intent.focus.selector().is_preliminary() => {
                return Err(Unasked::NotNow);
            }
            // What the server refused may be asked again in the same words, and so may a question whose try broke a rule.
            // The refusal and the count of the tries decide when.
            Some(FocusedStage::Cancelled { key, may_be_asked_again: false })
                if key == intent.key().map_err(Rejected::Rule)? =>
            {
                return Err(Unasked::NotNow);
            }
            _ => (),
        }
        if self.round.stopped.is_cancelled() {
            return Err(Unasked::NotNow);
        }
        proof?;
        let verified = verify_execution_admission(
            self.backend,
            outbox,
            &target.connection,
            &intent.qualification,
            self.recovery,
            self.round,
        );
        let verified = metadata(verified.await)?.ok_or(Unasked::Never(Unsupported))?;
        if self.round.stopped.is_cancelled()
            || metadata(self.backend.route_revision(&target.connection))?.flatten().as_deref()
                != Some(route.revision.as_str())
        {
            return Err(Unasked::NotNow);
        }
        match verified {
            ExecutionAdmissionStatus::Verified(_) => {}
            ExecutionAdmissionStatus::Refused(issue) => return Err(Unasked::Never(issue)),
            ExecutionAdmissionStatus::EvidenceUnavailable => return Err(Unasked::Never(EvidenceUnavailable)),
        }
        let live = live_request(episode, &intent.focus);
        let job = crate::collector::fleet::schedule::focused_job(&intent, target, FOCUSED_COOLDOWN_SECONDS, live)
            .map_err(Rejected::Rule)?;
        Ok((intent, job))
    }
}

fn live_request(episode: &DiagnosticEpisode, focus: &DiagnosticFocus) -> Option<LiveRequest> {
    // Others waited for the same page before it. Their questions are over.
    let of_many = episode.seen_waits().is_some();
    let first_seen_at = if of_many { &episode.last_seen_at } else { &episode.first_seen_at }.datetime();
    let request = focus.request();
    let since = || request.and_then(ActivityRequestFocus::runs_since).unwrap_or(first_seen_at);
    focus.cannot_wait(episode).then(|| LiveRequest {
        first_seen_at,
        runs_since: episode.signal.is_only_slow().then(since),
        statement: request.and_then(|request| request.original.statement_plan()),
        before_polls: matches!(episode.signal, DiagnosticSignal::LockWait { .. }),
    })
}

pub(super) fn metadata<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(error.detail, None | Some(ErrorDetail::ConnectionNotFound))
                && matches!(error.code, ErrorCode::NotFound | ErrorCode::Unsupported) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
