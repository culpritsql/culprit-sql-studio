//! Offline analysis runs on sealed evidence. This module has no provider, credential or native query dependency.
use culprit_protocol::recipes::recipe_catalog_is_valid;
mod built_from;
mod heavy_statements;
pub(crate) use heavy_statements::follow_hour;
mod later_history;
pub(crate) use later_history::compare_later_read;
mod long_runs;
mod one_at_a_time;
mod one_target;
mod original_history;
mod planning;
pub(crate) use planning::continuation_due;
mod source_reads;
pub(crate) mod store;
#[cfg(test)]
pub(crate) use store::Plant;
use store::{HistoryStep, StepRefused, Unfit, Unsaved};
pub(crate) use store::{Judged, Rejected, rule_broken};
mod transition;
mod unfollowed;
mod unobserved;
mod whole_input;
#[cfg(test)]
pub(crate) use transition::set_analysis;
pub(crate) use transition::{close_general_question, defer_question, leave_unasked, record_investigation};
pub(crate) use unobserved::{Unread, stop_observing};
pub(crate) use whole_input::whole_input;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;
use crate::collector::delivery::diagnostic_recovery;
use crate::collector::delivery::recovery::{RecoveryStore, is_unusable, unreachable};
use crate::collector::outbox::DiagnosticInput;
use crate::collector::outbox::DiagnosticUpdate;
use crate::collector::outbox::EvidenceRead;
use crate::collector::outbox::Outbox;
use crate::collector::outbox::{PassedOver, SelectedInput, is_missing};
use culprit_checks::blocking::RunLimits;
use culprit_core::collector_diagnostics::{Diagnosis, DiagnosticAnalysisInput};
// Concrete receipt and policy types supplied by the existing Outbox and fleet.
use culprit_core::telemetry::{
    ActivityFrameEvidence, ActivityRequestFocus, CollectionDescription, CollectionRequest,
    DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan,
    DiagnosticInvestigationEvent, DiagnosticInvestigationIntent, DiagnosticInvestigationOutcome, DiagnosticOriginalRow,
    DiagnosticRevision, DiagnosticSourceKind, ExportedRecord, FleetInventory, FleetSchedule, MAX_DIAGNOSTIC_INPUTS,
    RecipeAdmission, RecipeDescriptor, RecipeSelector, RecordedExecutionFocus, ScheduledCollection, SourceReadFocus,
    SourceReadQuestion, SourceReadStage, SourceReadStageState, TelemetryCollection, TelemetryRecord,
    diagnostic_original_source_kind,
};
use culprit_model::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Error, ErrorDetail, Result};
use culprit_protocol::{
    CollectionSubject, CollectionTarget,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    own_focus::BuildsOn,
};
use culprit_protocol::{DiagnosisRefusal, DiagnosticCheckpoint, DiagnosticEvidenceRef, TelemetryStream, capture_id};
use std::{collections::BTreeSet, time::Duration};
use tokio_util::sync::CancellationToken;

const RECOVERY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The archive worker tries again within five minutes, and its answer counts for everybody. Collection asks for itself
/// only if nobody else did, because no database is read while it waits.
const ASK_SILENT_ARCHIVE_AFTER: Duration = Duration::from_secs(6 * 60);

#[derive(Clone)]
pub struct DiagnosticPolicies {
    assignments: Vec<DiagnosticAssignment>,
}
#[derive(Clone)]
struct DiagnosticAssignment {
    connection: String,
    subject: CollectionSubject,
    policy: ActivityPolicy,
    /// For each kind of scheduled read, how long it can be silent before it's late.
    longest_silences: Vec<(TelemetryCollection, Duration)>,
    recipes: Option<Vec<RecipeDescriptor>>,
    /// The fleet's polls leave no gap that a follow-up fits into.
    crowded: bool,
}
impl DiagnosticAssignment {
    /// `None` if nothing here plans such reads. Two schedules can read the same, and the slower one decides.
    fn longest_silence(&self, input: &DiagnosticInput) -> Option<Duration> {
        let read = input.source.observation.collection();
        self.longest_silences.iter().filter(|(planned, _)| *planned == read).map(|(_, silence)| *silence).max()
    }
}
impl DiagnosticPolicies {
    pub fn for_activity(connection: &str, subject: CollectionSubject, policy: ActivityPolicy) -> Result<Self> {
        subject.validate()?;
        policy.validate()?;
        if connection.is_empty() || connection.len() > 256 || connection.chars().any(char::is_control) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self {
            assignments: vec![DiagnosticAssignment {
                connection: connection.into(),
                subject,
                policy,
                longest_silences: Vec::new(),
                recipes: None,
                crowded: false,
            }],
        })
    }
    pub fn from_inventory(inventory: &FleetInventory, shard: &str) -> Result<Self> {
        inventory.validate_assignments(shard)?;
        let assignments = inventory
            .targets
            .iter()
            .filter(|target| target.shard == shard)
            .filter_map(|target| {
                let activity = target.schedules.iter().find_map(|schedule| match &schedule.collection {
                    ScheduledCollection::Activity { policy } => Some(policy.clone()),
                    _ => None,
                });
                let observes_originals = target
                    .schedules
                    .iter()
                    .any(|schedule| DiagnosticSourceKind::supports_collection(schedule.collection.collection()));
                if activity.is_none() && !observes_originals {
                    return None;
                }
                let silence = |schedule: &FleetSchedule| (schedule.collection.collection(), schedule.longest_silence());
                Some(DiagnosticAssignment {
                    connection: target.connection.clone(),
                    subject: target.subject.clone(),
                    // This policy is consumed only for Activity. Source-native conditions keep their own evidence rules.
                    policy: activity.unwrap_or_default(),
                    longest_silences: target.schedules.iter().map(silence).collect(),
                    recipes: None,
                    crowded: false,
                })
            })
            .collect();
        Ok(Self { assignments })
    }
    /// Bind declarations from the selected provider without constructing it or resolving source credentials.
    /// No declaration authorizes native work or identifies the resource behind a saved route.
    pub fn with_recipes(mut self, connection: &str, recipes: Vec<RecipeDescriptor>) -> Result<Self> {
        self.set_recipes(connection, recipes)?;
        Ok(self)
    }
    pub(crate) fn set_recipes(&mut self, connection: &str, recipes: Vec<RecipeDescriptor>) -> Result<()> {
        if !recipe_catalog_is_valid(&recipes) {
            let invalid = CollectionStop::InvalidPage.error();
            return Err(locate_error!(invalid.with_message(culprit_model::t!("collector.source.invalid_reads"))));
        }
        let recipes = planning::canonical_catalog(recipes)?;
        let mut matched = false;
        for assignment in self.assignments.iter_mut().filter(|assignment| assignment.connection == connection) {
            assignment.recipes = Some(recipes.clone());
            matched = true;
        }
        if !matched {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn recipes_of(&self, connection: &str) -> Option<&[RecipeDescriptor]> {
        self.assignments.iter().find(|assignment| assignment.connection == connection)?.recipes.as_deref()
    }
    pub(crate) fn set_crowded(&mut self, connections: &std::collections::BTreeSet<String>) {
        for assignment in &mut self.assignments {
            assignment.crowded = connections.contains(&assignment.connection);
        }
    }
    pub(crate) fn connections(&self) -> std::collections::BTreeSet<&str> {
        self.assignments.iter().map(|assignment| assignment.connection.as_str()).collect()
    }
    fn assignment(&self, input: &DiagnosticInput) -> Result<Option<&DiagnosticAssignment>> {
        let target = input.controller_target()?;
        Ok(self
            .assignments
            .iter()
            .find(|assignment| assignment.connection == input.connection && assignment.subject.accepts(target)))
    }
    fn for_input(&self, input: &DiagnosticInput) -> Result<ActivityPolicy> {
        Ok(self.assignment(input)?.map(|assignment| assignment.policy.clone()).unwrap_or_default())
        // Recovered evidence can have no current saved route. Its analysis explicitly stores this policy;
        // a policy match never supplies native identity or authorizes a new connection.
    }
}

use culprit_collector::{
    diagnostics::{DiagnosticQueue, DiagnosticTurn, analyze_next_in, analyze_pending_in, drain_pending_in},
    failing::{Failed, Stage, is_its_own},
};

/// Which inputs a turn takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inputs {
    /// Only polls and answers. An incident can be over within seconds, and they are small.
    Quick,
    /// Those first, and then every other capture.
    All,
}

struct NativeQueue<'a> {
    outbox: &'a mut Outbox,
    policies: &'a DiagnosticPolicies,
    recovery: Option<&'a dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &'a CancellationToken,
    inputs: Inputs,
    selected: Option<SelectedInput>,
    /// Up to here, every pending input belongs to a target that was set aside.
    passed: i64,
}

/// Over after a while, so this input only waits for the next turn.
fn waits(error: &Error) -> bool {
    unreachable(error) || OutboxProblem::refused_for_room(error)
}

impl NativeQueue<'_> {
    fn waiting(&self) -> PassedOver {
        let records = self.outbox.records();
        let returning = self.outbox.returning();
        let mut waiting = PassedOver {
            targets: records.waiting_groups(Stage::Analysis),
            inputs: records.resting(Stage::Analysis),
            from: returning.first_places(),
        };
        waiting.targets.extend(returning.undiagnosed());
        for (input, _) in &self.outbox.set_aside {
            waiting.targets.extend(input.target.clone());
            waiting.inputs.push(input.observation.clone());
        }
        waiting
    }

    /// Keeps the input with its reason. After its last try it is finished like one that breaks a rule, so that the later
    /// ones of its database go on. If every input fails, it stays unless that can be saved.
    async fn failed(&mut self, selected: SelectedInput, error: &Error) -> Result<DiagnosticTurn> {
        let SelectedInput { observation, target } = selected;
        let from = self.outbox.sample_of(&observation).await.unwrap_or_default();
        let read_at = from.as_ref().and_then(|from| from.read_at.as_deref());
        let failed = Failed { group: target.as_deref(), read_at, ..Failed::new(Stage::Analysis, &observation) };
        let failed = from.as_ref().map_or(failed, |from| failed.of(&from.connection));
        let records = self.outbox.records().clone();
        let is_given_up = records.failed(failed, error).await?.is_given_up();
        if !is_given_up && !records.failing().has_to_test_itself(Stage::Analysis, &observation) {
            return Ok(DiagnosticTurn::Resting);
        }
        let finished = match self.outbox.load_input(&observation).await {
            Ok(input) => save(self.outbox, input, Err(error.clone())).await,
            Err(error) => Err(error),
        };
        let is_saved = match self.outbox.finish_step(finished).await {
            Ok(DiagnosticTurn::Committed) => true,
            Err(error) if !is_its_own(&error) => return Err(error),
            _ => false,
        };
        records.finished_without(failed, error, is_saved).await?;
        if is_given_up && !is_saved {
            self.outbox.discard_input(&observation, error).await?;
        }
        Ok(DiagnosticTurn::Resting)
    }
}

impl<'a> NativeQueue<'a> {
    fn new(
        outbox: &'a mut Outbox,
        policies: &'a DiagnosticPolicies,
        recovery: Option<&'a dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self { outbox, policies, recovery, cancellation, inputs: Inputs::All, selected: None, passed: 0 }
    }
}

impl DiagnosticQueue for NativeQueue<'_> {
    const MAX_INPUTS: u32 = MAX_DIAGNOSTIC_INPUTS as u32;
    type Input = Box<DiagnosticInput>;

    async fn next(&mut self) -> Result<Option<Self::Input>> {
        // Also when every input that this loop tried failed in the same way.
        while !self.outbox.records().stage_waits(Stage::Analysis) {
            let waiting = self.waiting();
            let next = self
                .outbox
                .next_diagnostic_input_beside(DIAGNOSTIC_CONTROLLER_VERSION, self.inputs, waiting, self.passed)
                .await?;
            let Some((passed, chosen)) = next else { return Ok(None) };
            self.passed = passed;
            match chosen {
                Ok(input) => {
                    self.selected = Some(SelectedInput {
                        observation: input.parent.capture.observation_id.clone(),
                        target: Some(input.controller_target()?.telemetry_id()?),
                    });
                    return Ok(Some(input));
                }
                // The inputs of the other databases go on.
                Err((selected, error)) if is_its_own(&error) => _ = self.failed(selected, &error).await?,
                Err((selected, error)) if waits(&error) => self.outbox.set_aside.push((selected, error)),
                Err((_, error)) => return Err(error),
            }
        }
        Ok(None)
    }

    async fn process(&mut self, input: Self::Input) -> Result<DiagnosticTurn> {
        if self.outbox.queue_room().await?.admit_diagnosis().is_err() {
            // One that was stopped or that lost a race may already hold a part of the room it needs.
            self.outbox.release_original_histories().await?;
            self.outbox.queue_room().await?.admit_diagnosis()?;
        }
        let observation = input.parent.capture.observation_id.clone();
        let turn = Box::pin(analyze_input(self.outbox, input, self.policies, self.recovery, self.cancellation)).await;
        match self.outbox.finish_step(turn).await {
            Ok(DiagnosticTurn::Committed) => {
                self.outbox.got_past(&observation);
                self.outbox.records().went_well(Stage::Analysis, &observation).await?;
                Ok(DiagnosticTurn::Committed)
            }
            // It fitted at the start, so what no longer fits is an unusually long history of this database alone.
            Err(error) if waits(&error) => {
                self.outbox.release_original_histories().await?;
                Ok(DiagnosticTurn::Blocked(error))
            }
            // A capture that it needs was put aside since this input was selected. The next look counts it as lost.
            Err(error) if is_missing(&error) => Ok(DiagnosticTurn::Stale(error)),
            Err(error) if is_its_own(&error) => {
                self.outbox.release_original_histories().await?;
                match self.selected.take() {
                    Some(selected) => self.failed(selected, &error).await,
                    None => Err(error),
                }
            }
            turn => turn,
        }
    }

    fn set_aside(&mut self, error: Error) {
        self.outbox.set_aside.extend(self.selected.take().map(|input| (input, error)));
    }

    fn turn_ended(&mut self) {
        self.passed = 0;
        // Behind them, the other captures are still to be tried.
        if self.inputs == Inputs::Quick {
            return;
        }
        // The service reports a silent archive for all databases at once.
        let oldest = std::mem::take(&mut self.outbox.set_aside).into_iter().find(|(_, error)| !unreachable(error));
        self.outbox.left_stale(oldest.map(|(input, moved)| (input.observation, moved)));
    }
}

/// One piece of the work of a turn. False when nothing of this kind is left to try.
pub async fn analyze_next(
    outbox: &mut Outbox,
    policies: &DiagnosticPolicies,
    cancellation: &CancellationToken,
    inputs: Inputs,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
) -> Result<bool> {
    let mut queue = NativeQueue { inputs, ..NativeQueue::new(outbox, policies, recovery, cancellation) };
    analyze_next_in(&mut queue, cancellation).await
}

pub async fn analyze_pending(
    outbox: &mut Outbox,
    policies: &DiagnosticPolicies,
    cancellation: &CancellationToken,
    limit: u32,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
) -> Result<u32> {
    let mut queue = NativeQueue::new(outbox, policies, recovery, cancellation);
    analyze_pending_in(&mut queue, cancellation, limit).await
}

pub async fn drain_pending(
    outbox: &mut Outbox,
    policies: &DiagnosticPolicies,
    cancellation: &CancellationToken,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
) -> Result<()> {
    let mut queue = NativeQueue::new(outbox, policies, recovery, cancellation);
    drain_pending_in(&mut queue, cancellation).await
}

/// One selected input retains its original evidence and commits before the bounded queue advances.
/// Heap storage keeps all-family recovery branches out of the caller's suspended queue frame; it creates no
/// task, parallel reader, renewed deadline or independent cancellation/commit owner.
async fn analyze_input(
    outbox: &mut Outbox,
    input: Box<DiagnosticInput>,
    policies: &DiagnosticPolicies,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Result<DiagnosticTurn> {
    let groups = match original_history::groups(&input) {
        Ok(groups) => groups,
        Err(error) => return save(outbox, input, Err(error)).await,
    };
    let input = match Box::pin(original_history::reconcile(outbox, input, groups, recovery, cancellation)).await? {
        Some(HistoryStep::Saved(input)) => input,
        Some(HistoryStep::Stale(moved)) => return Ok(DiagnosticTurn::Stale(moved)),
        None => return Ok(DiagnosticTurn::Waiting),
    };
    let analyzed = match Box::pin(analyze_known(outbox, &input, policies, recovery, cancellation)).await {
        Ok(Some(analyzed)) => analyzed,
        Ok(None) => return Ok(DiagnosticTurn::Waiting),
        Err(Rejected::Rule(error)) => Ok(drop_answer(&input, &error, &culprit_collector::clock::now().to_rfc3339())?),
        // What isn't here is asked of the archive first. A queue without one has lost it.
        Err(Rejected::Failed(error)) if recovery.is_some() && is_unusable(&error) || is_missing(&error) => {
            Ok(refuse(&input, DiagnosisRefusal::HistoryMissing, &culprit_collector::clock::now().to_rfc3339())?)
        }
        Err(Rejected::Failed(error)) => return Err(error),
    };
    let longest_silence = policies.assignment(&input)?.and_then(|assignment| assignment.longest_silence(&input));
    let news = analyzed.as_ref().ok().map(|diagnosis| one_target::News::of(&input, diagnosis, longest_silence));
    let news = news.transpose()?.flatten();
    let turn = save(outbox, input, analyzed).await?;
    if let (DiagnosticTurn::Committed, Some(news)) = (&turn, news) {
        news.keep(outbox).await?;
    }
    Ok(turn)
}

/// The outer error is about what the input builds on, the inner one about its own content. None after a cancellation.
async fn analyze_known(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    policies: &DiagnosticPolicies,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Judged<Option<Result<Diagnosis>>> {
    let now = || culprit_collector::clock::now().to_rfc3339();
    #[cfg(test)]
    if input.investigation_intent()?.is_some() {
        outbox.files.run(|| |files: &mut crate::collector::outbox::Files| Ok(files.planted_answer())).await??;
    }
    // Whoever asked was a saved incident of this database. If none is left, their history is lost, and the answer itself
    // has no fault.
    if input.checkpoint.is_none() && input.investigation_intent()?.is_some() {
        return Ok(Some(refuse(input, DiagnosisRefusal::HistoryMissing, &now())));
    }
    if input.source.observation.is_source_read_result() {
        let Some(original) = source_reads::parents(outbox, input, recovery, cancellation).await? else {
            return Ok(None);
        };
        let at = now();
        return Ok(Some(match source_reads::analyze(input, &original, &at) {
            Ok(Some(update)) => Ok(update.into()),
            // The incident or its question was in a diagnosis that never reached the archive.
            Ok(None) => refuse(input, DiagnosisRefusal::HistoryMissing, &at),
            Err(error) => Err(error),
        }));
    }
    if let Some(focus) = input.source.focus()
        && !verify_focus_parent(outbox, &input.connection, focus, recovery, cancellation).await?
    {
        return Ok(None);
    }
    if let Some(intent) = input.investigation_intent()?
        && let DiagnosticFocus::RecordedExecution { focus } = &intent.focus
    {
        let Some((source, row)) =
            resolve_evidence(outbox, &input.connection, &focus.parent, recovery, cancellation).await?
        else {
            return Ok(None);
        };
        if !intent.matches_parent_record(&source, &row) {
            return Err(rule_broken!(DeliveryProblem::Integrity.error()));
        }
    }
    if let Some(intent) = input.investigation_intent()?
        && let Some(owner) = &intent.shared_owner
    {
        let Some((source, row)) = resolve_evidence(outbox, &input.connection, owner, recovery, cancellation).await?
        else {
            return Ok(None);
        };
        if !intent.matches_shared_owner(&source, &row) {
            return Err(rule_broken!(DeliveryProblem::Integrity.error()));
        }
    }
    let assignment = policies.assignment(input)?;
    let analyzed = match native_follow_up(outbox, input, policies, recovery, cancellation).await? {
        FollowUp::WaitingForParent => return Ok(None),
        FollowUp::Analyzed(analyzed) => *analyzed,
        FollowUp::Standard => {
            let known = long_runs::earlier_runs(outbox, input).await?;
            let policy = policies.for_input(input)?;
            let (limits, at) = (RunLimits::with_earlier_runs(&policy, &known), now());
            match analyze(input, limits, &at, None) {
                Ok(diagnosis) => match one_target::on_this_server(outbox, input, &diagnosis).await? {
                    None => Ok(diagnosis),
                    others => {
                        let on_this_server = others.as_ref();
                        DiagnosticAnalysisInput { on_this_server, ..analysis_of(input, &input.original_rows(), None) }
                            .analyze(limits, &at)
                    }
                },
                Err(error) => Err(error),
            }
        }
    };
    Ok(Some(analyzed.and_then(|mut diagnosis| {
        diagnosis.refusals.extend(planning::qualify_questions(input, assignment, &mut diagnosis.update)?);
        diagnosis.refusals.extend(planning::settle_original_observations(input, &mut diagnosis.update)?);
        Ok(diagnosis)
    })))
}

/// Analysis can wait on recovery reads, so it holds no lock and its input may be out of date by now. It reads nothing
/// itself, so its error is about the content of this input. That must not stop the diagnosis of other databases.
async fn save(outbox: &mut Outbox, input: Box<DiagnosticInput>, analyzed: Result<Diagnosis>) -> Result<DiagnosticTurn> {
    let diagnosis = match analyzed {
        Ok(diagnosis) => diagnosis,
        Err(error) => refuse(&input, broken_rule(&error), &culprit_collector::clock::now().to_rfc3339())?,
    };
    Ok(match outbox.commit_or_refuse(input, diagnosis).await? {
        HistoryStep::Saved(()) => DiagnosticTurn::Committed,
        HistoryStep::Stale(moved) => DiagnosticTurn::Stale(moved),
    })
}

fn broken_rule(error: &Error) -> DiagnosisRefusal {
    DiagnosisRefusal::Content { rule: DiagnosisRefusal::rule_of(error) }
}

/// A follow-up question that breaks a rule, which is a fault in Culprit. Its incident goes without the answer, and
/// everything else goes on. Returns what the incident says about it.
pub(crate) fn lose_question(
    outbox: &Outbox,
    connection: &str,
    server: &CollectionTarget,
    incident: &str,
    error: &Error,
) -> DiagnosticAnalysisIssue {
    let rule = DiagnosisRefusal::rule_of(error);
    let refusal = DiagnosisRefusal::Incident { incident: incident.to_owned(), rule: rule.clone() };
    outbox.refused_diagnosis(connection, server, refusal);
    DiagnosticAnalysisIssue::NotPlanned { rule }
}

/// Finish an input that can't be analyzed. No incident is added or ends, and a question that this input was to answer
/// ends without an answer. An incident that can't take even that stays as it was.
fn refuse(input: &DiagnosticInput, refusal: DiagnosisRefusal, at: &str) -> Result<Diagnosis> {
    let history_missing = refusal == DiagnosisRefusal::HistoryMissing;
    end_question(input, refusal, at, |episode, intent| {
        if history_missing {
            episode.lose_history(intent, at)
        } else {
            episode.leave_unanswered(intent, &input.parent, at)
        }
    })
}

/// Finish an answer that no longer fits what its question was asked about. The question stays open, and whoever asked it
/// counts this try.
fn drop_answer(input: &DiagnosticInput, error: &Error, at: &str) -> Result<Diagnosis> {
    let rule = DiagnosisRefusal::rule_of(error);
    let refusal = DiagnosisRefusal::Answer { rule: rule.clone() };
    end_question(input, refusal, at, |episode, intent| episode.drop_answer(intent, rule, at))
}

fn end_question(
    input: &DiagnosticInput,
    refusal: DiagnosisRefusal,
    at: &str,
    end: impl FnOnce(&DiagnosticEpisode, &DiagnosticInvestigationIntent) -> Result<Option<DiagnosticRevision>>,
) -> Result<Diagnosis> {
    let question = input.investigation_intent()?.and_then(|intent| {
        let episode = input.checkpoint.as_ref()?.episodes.iter().find(|episode| episode.id == intent.episode_id)?;
        Some((intent, episode))
    });
    let mut refusals = BTreeSet::from([refusal]);
    let ended = match question.map(|(intent, episode)| end(episode, intent)).transpose() {
        Ok(ended) => ended.flatten(),
        Err(error) => {
            refusals.extend(question_stays(input, &error)?);
            None
        }
    };
    finish_input(input, refusals, ended, at)
}

/// What is left of a diagnosis that the history didn't take: the steps of the other incidents, or else the end of the
/// question, or else only the end of the input. None if there was nothing more to leave out.
fn with_less(input: &DiagnosticInput, mut tried: Diagnosis, unfit: &Unfit) -> Result<Option<Diagnosis>> {
    let is_lost = tried.refusals.iter().any(DiagnosisRefusal::loses_sample);
    let left = match unfit {
        Unfit::Incidents(refused) if !is_lost => unfollowed::leave_out(input, &mut tried, refused),
        Unfit::Incidents(refused) => refused.values().next().map_or(Ok(()), |why| Err(why.clone().into())),
        Unfit::Diagnosis(error) => Err(error.clone()),
    };
    let Err(error) = left else { return Ok(Some(tried)) };
    let Diagnosis { update, mut refusals, .. } = tried;
    let at = update.analyzed_at.as_str();
    if !is_lost {
        let mut less = refuse(input, broken_rule(&error), at)?;
        // Those are missing for a reason of their own.
        less.refusals.extend(refusals.into_iter().filter(|refusal| refusal.missed_incident().is_some()));
        return Ok(Some(less));
    }
    if update.revisions.is_empty() {
        return Ok(None);
    }
    refusals.extend(question_stays(input, &error)?);
    finish_input(input, refusals, None, at).map(Some)
}

/// The incident of the question that this input was to answer couldn't take that the question is over.
fn question_stays(input: &DiagnosticInput, error: &Error) -> Result<Option<DiagnosisRefusal>> {
    let refused = |intent: &DiagnosticInvestigationIntent| DiagnosisRefusal::Incident {
        incident: intent.episode_id.clone(),
        rule: DiagnosisRefusal::rule_of(error),
    };
    Ok(input.investigation_intent()?.map(refused))
}

/// The incidents stay as they were, except for the one whose question ends.
fn finish_input(
    input: &DiagnosticInput,
    refusals: BTreeSet<DiagnosisRefusal>,
    ended: Option<DiagnosticRevision>,
    at: &str,
) -> Result<Diagnosis> {
    let mut checkpoint = DiagnosticCheckpoint {
        controller_version: input.controller_version,
        target: input.controller_target()?.clone(),
        input: input.parent.clone(),
        watches: input.checkpoint.as_ref().map(|checkpoint| checkpoint.watches.clone()).unwrap_or_default(),
        ended: input.checkpoint.as_ref().map(|checkpoint| checkpoint.ended.clone()).unwrap_or_default(),
        recorded: input.checkpoint.as_ref().map(|checkpoint| checkpoint.recorded.clone()).unwrap_or_default(),
        episodes: input.checkpoint.as_ref().map(|checkpoint| checkpoint.episodes.clone()).unwrap_or_default(),
    };
    if let Some(revision) = &ended {
        let episode = checkpoint.episodes.iter_mut().find(|episode| episode.id == revision.episode.id);
        *episode.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))? = revision.episode.clone();
    }
    checkpoint.episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
    let update = DiagnosticUpdate {
        step_id: capture_id(&("diagnosis-refused-v1", &input.parent, &refusals, &input.checkpoint))?,
        analyzed_at: culprit_model::UtcInstant::parse(at)
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
        revisions: ended.into_iter().collect(),
        historical_episodes: Vec::new(),
        checkpoint,
    };
    Ok(Diagnosis { refusals, ..update.into() })
}

enum FollowUp {
    Standard,
    WaitingForParent,
    Analyzed(Box<Result<Diagnosis>>),
}

/// An answer that its engine made out of a whole poll is analyzed together with that poll.
async fn native_follow_up(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    policies: &DiagnosticPolicies,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Judged<FollowUp> {
    let Some((scope, from)) = input.source.own_scope().and_then(|scope| Some((scope, scope.built_from()?))) else {
        return Ok(FollowUp::Standard);
    };
    let Some(poll) = built_from::poll(outbox, &input.connection, scope, &from, recovery, cancellation).await? else {
        return Ok(FollowUp::WaitingForParent);
    };
    let now = culprit_collector::clock::now().to_rfc3339();
    let analyzed = analyze(input, &policies.for_input(input)?, &now, Some(&poll.activity_frame()?));
    Ok(FollowUp::Analyzed(Box::new(analyzed)))
}

async fn verify_focus_parent(
    outbox: &mut Outbox,
    connection: &str,
    focus: &ActivityRequestFocus,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Judged<bool> {
    let Some((source, row)) = resolve_evidence(outbox, connection, &focus.parent, recovery, cancellation).await? else {
        return Ok(false);
    };
    let TelemetryRecord::Activity(original) = &row.record else {
        return Err(rule_broken!(CollectionStop::InvalidPage.error()));
    };
    if !focus.matches_parent(&source, original, &focus.parent) {
        return Err(rule_broken!(CollectionStop::InvalidPage.error()));
    }
    Ok(true)
}

/// Authenticate exact local evidence first. Only a genuinely absent capture permits bounded archive recovery.
/// Activity parents are cached as evidence only, so a later native reservation can pin the same original row.
/// What was here or is cached now stays until the caller's step is over, see `Outbox::finish_step`.
/// Other artifacts remain transient. Neither path installs or acknowledges native work.
pub(crate) async fn resolve_evidence(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticEvidenceRef,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    if wait.cancellation().is_cancelled() {
        return Ok(None);
    }
    match outbox.hold_evidence(reference).await {
        Err(error) if is_missing(&error) => {
            let read = EvidenceRead {
                operation: "read-evidence",
                connection,
                capture: &reference.capture,
                row: Some(reference),
            };
            let recovered = match recovery {
                Some(recovery) => archived_evidence(outbox, read, reference, recovery, wait).await,
                None => Err(error),
            };
            recovered.inspect_err(|error| outbox.unusable(read, error))
        }
        evidence => evidence.map(Some),
    }
}

/// What it gets from the archive is held like evidence that was here already.
async fn archived_evidence(
    outbox: &mut Outbox,
    read: EvidenceRead<'_>,
    reference: &DiagnosticEvidenceRef,
    recovery: &dyn RecoveryStore<culprit_core::evidence::NativeRange>,
    wait: &dyn ArchiveWait,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    if outbox.recovery_store_id() != Some(recovery.id()) {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    outbox.known_unusable(read)?;
    check_archive_answers(recovery)?;
    let cached = if reference.stream == TelemetryStream::ActivityObservations {
        read_recovery(recover_activity_evidence(recovery, reference), wait).await?
    } else {
        let archived = diagnostic_recovery::load_diagnostic_evidence(recovery, reference);
        let Some(recovered) = read_recovery(archived, wait).await? else { return Ok(None) };
        if !recovered.can_cache() {
            return Ok(Some(recovered.into_parts()));
        }
        // Shared owner evidence uses the same bounded cache and pin inventory as original activity.
        // It remains acknowledged evidence only, never a native input or an admission authority.
        Some(recovered.into_cached_input()?)
    };
    let Some(cached) = cached else { return Ok(None) };
    // Cache mutation owns its transaction even if cancellation arrives after the read has settled.
    outbox.cache_diagnostic_evidence(read.connection, cached).await?;
    outbox.hold_evidence(reference).await.map(Some)
}

async fn recover_activity_evidence(
    recovery: &dyn RecoveryStore<culprit_core::evidence::NativeRange>,
    reference: &DiagnosticEvidenceRef,
) -> Result<diagnostic_recovery::RecoveredDiagnosticInput> {
    let advertised = recovery.capture_manifest(&reference.capture).await?;
    diagnostic_recovery::verify_reference(&advertised, reference)?;
    let advertised_digest = advertised.digest()?;
    let recovered = diagnostic_recovery::load_diagnostic_input(recovery, &advertised.range_id).await?;
    if recovered.range().manifest_digest() != advertised_digest {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    diagnostic_recovery::verify_reference(recovered.range().manifest(), reference)?;
    Ok(recovered)
}

/// Several databases must not wait one after the other for the same silent archive.
pub(crate) fn check_archive_answers<D: culprit_protocol::RangeDomain>(store: &dyn RecoveryStore<D>) -> Result<()> {
    match store.silence() {
        Some(silence) if silence.last_asked.elapsed() < ASK_SILENT_ARCHIVE_AFTER => {
            Err(locate_error!(DeliveryProblem::Transport.error(), "diagnostic.archive.silent"))
        }
        _ => Ok(()),
    }
}

/// Who waits for an answer of the archive. No database is read meanwhile.
pub(crate) trait ArchiveWait: Sync {
    fn cancellation(&self) -> &CancellationToken;
    /// The wait begins, and it may last this long. It doesn't begin if that is no time at all. No read lasts longer than
    /// `RECOVERY_READ_TIMEOUT`.
    fn begins(&self) -> Duration {
        Duration::MAX
    }
    /// Whether the archive has answered.
    fn ends(&self, _answered: bool) {}
}

impl ArchiveWait for CancellationToken {
    fn cancellation(&self) -> &CancellationToken {
        self
    }
}

/// None if the caller waits no longer.
pub(crate) async fn read_recovery<T>(
    read: impl std::future::Future<Output = Result<T>>,
    wait: &dyn ArchiveWait,
) -> Result<Option<T>> {
    let longest = wait.begins();
    if longest.is_zero() {
        return Ok(None);
    }
    // No source or cache mutation has started. Dropping this read on shutdown leaves every obligation untouched.
    let result = tokio::select! { biased;
        _ = wait.cancellation().cancelled() => Ok(None),
        result = read_in_time(read) => result.map(Some),
        _ = tokio::time::sleep(longest) => Ok(None),
    };
    wait.ends(!matches!(result, Ok(None)));
    result
}

pub(crate) async fn read_in_time<T>(read: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let read = tokio::time::timeout(RECOVERY_READ_TIMEOUT, read).await;
    read.map_err(|_| locate_error!(DeliveryProblem::Transport.error(), "diagnostic.archive.deadline"))?
}

fn analyze<'l>(
    input: &DiagnosticInput,
    limits: impl Into<RunLimits<'l>>,
    analyzed_at: &str,
    original_activity: Option<&ActivityFrameEvidence<'_>>,
) -> Result<Diagnosis> {
    analysis_of(input, &input.original_rows(), original_activity).analyze(limits, analyzed_at)
}

fn analysis_of<'a>(
    input: &'a DiagnosticInput,
    rows: &'a [DiagnosticOriginalRow<'a>],
    original_activity: Option<&'a ActivityFrameEvidence<'a>>,
) -> DiagnosticAnalysisInput<'a> {
    DiagnosticAnalysisInput {
        original_activity,
        source: &input.source,
        parent: &input.parent,
        controller_version: input.controller_version,
        investigation: input.investigation.as_ref(),
        rows,
        checkpoint: input.checkpoint.as_ref(),
        original_history: input.original_history.as_ref(),
        historical_episodes: &input.historical_episodes,
        counter_predecessors: &input.counter_predecessors,
        replication_predecessors: &input.replication_predecessors,
        on_this_server: None,
    }
}
