//! Automatic work remains local and serialized by the existing Files owner. Native authority is unchanged.

use super::capture::{SynthesisCapture, in_step};
use crate::collector::outbox::{
    CAPTURE_ALLOWANCE, CompletedCaptureBudget, Files, MAX_REQUEST_BYTES, Outbox, OutboxDelivery,
    artifacts::VerificationObserver,
    completed_capture::{CaptureWork, CompletedCaptureRead, ReadControl},
    problem,
    records::diagnostics as waiting,
    repository as capture_journal, storage,
};
use crate::collector::synthesis::*;
use crate::collector::{answers, ledger};
use culprit_collector::failing::{Failed, Stage, rule_of};
use culprit_model::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::MAX_DERIVED_OUTPUT_BYTES;
use tokio::time::Instant;
mod catalog;
mod context;
mod heads;
mod journal;
mod news;
mod points;
mod refused;
use context::{ContextPlan, decode_plan, encode_plan};
pub(crate) use journal::{before_remove, committed, pending};
pub(crate) use points::pin_diagnostic_history;

impl Outbox {
    /// Install the host's pure analyzer before its first source reservation. The durable policy and pending
    /// work survive restart; the executable callback and source authority are never serialized. An analyzer with other
    /// rules than the last one takes over the pending work.
    pub async fn register_automatic_synthesis(
        &mut self,
        automatic: &AutomaticSynthesis,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
    ) -> Result<()> {
        let control = control(operation, automatic.budget())?;
        automatic.analyzer()?;
        let registration = automatic.registration().clone();
        control.check()?;
        let records = self.records().clone();
        self.delivery()
            .with_read_operation(control, worker_guard, move |files, control| {
                control.check()?;
                // Other rules may be faster.
                files.register_synthesis(&registration, |tx| records.forget(tx, Stage::Synthesis))?;
                Ok(CaptureWork::Read(()))
            })
            .await
    }
}

impl OutboxDelivery {
    /// Failed terminal attempts remain visible after pending work is exhausted; Idle is not a health verdict.
    pub async fn synthesis_backlog(
        &self,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
    ) -> Result<SynthesisBacklog> {
        let control = control(operation, CompletedCaptureBudget::default())?;
        self.with_read_operation(control, worker_guard, |files, control| {
            let max_captures = files.journal.limits().max_captures;
            files
                .journal
                .with_snapshot(|tx| journal::backlog(tx, max_captures, &|| control.check()))
                .map(CaptureWork::Read)
        })
        .await
    }

    /// One turn owns metadata selection, every selected EOF proof, analysis and the ordinary Ready writer.
    /// The host drives this alongside its existing delivery work; no new source/scheduler is constructed.
    ///
    /// An analysis that ran out of time rests, and the others go on. It's tried again after a while and given up in the end.
    pub async fn synthesize_pending(
        &self,
        automatic: &AutomaticSynthesis,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
    ) -> Result<SynthesisTurn> {
        let records = self.records();
        let resting = records.resting(Stage::Synthesis);
        match self.attempt(automatic, resting, operation, worker_guard).await? {
            Attempt::Ended(turn) => {
                // Whatever its result is, there was time for this one.
                if let Some(primary) = turn.ended() {
                    records.went_well(Stage::Synthesis, &primary.capture.observation_id).await?;
                }
                Ok(turn)
            }
            Attempt::OutOfTime(late) => {
                let sample = &late.job.primary.capture.observation_id;
                let failed = Failed { out_of_time: true, ..Failed::new(Stage::Synthesis, sample).of(&late.connection) };
                // The same name whatever step it was in, so that a machine without time for any analysis can be told from a
                // sample that takes too long.
                let error = locate_error!(CollectionStop::TimedOut.error(), "synthesis.out_of_time");
                if records.failed(failed, &error).await?.is_given_up() {
                    return self.files.run(|| move |files| files.give_up(&late.job, &error)).await;
                }
                Ok(SynthesisTurn::Deferred { reason: SynthesisDeferral::LocalBudget })
            }
        }
    }

    /// `resting` are the originals whose turn hasn't come again.
    async fn attempt(
        &self,
        automatic: &AutomaticSynthesis,
        resting: Vec<String>,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
    ) -> Result<Attempt> {
        let budget = automatic.budget();
        let control = control(operation, budget)?;
        let analyzer = automatic.analyzer()?;
        let roster = automatic.roster().cloned();
        let registration = automatic.registration().clone();
        control.check()?;
        self.with_read_operation(control, worker_guard, move |files, control| {
            if !files.local_output_mutation_ready()? {
                return Ok(deferred(SynthesisDeferral::NativeCaptureOwned));
            }
            if !files.extensions.synthesis_registered()
                || files.journal.with_conn(journal::registration)?.as_ref() != Some(&registration)
            {
                return Ok(deferred(SynthesisDeferral::PolicyMismatch));
            }
            let selected = files.journal.with_accounted_tx(|tx| {
                journal::backfill::<SnapshotDataset>(tx, &registration, &|| control.check())?;
                let job = journal::next(tx, &registration, &resting, decode_plan)?;
                control.check()?;
                Ok(job)
            })?;
            let Some(job) = selected else {
                return Ok(CaptureWork::Read(Attempt::Ended(SynthesisTurn::Idle)));
            };
            let attempted = (|| {
                let mut read = CompletedCaptureRead::synthesis_control(job.primary.clone(), budget, control.clone())?;
                let primary = files
                    .synthesis_capture(&mut read)
                    .map_err(|error| in_step(error, |error| locate_error!(error, "synthesis.step.sample")))?;
                let Some(unchanged) = files.journal.with_conn(|conn| news::unchanged(conn, &primary))? else {
                    return Ok(None);
                };
                let context = match &job.plan {
                    Some(plan) => files
                        .replay_synthesis_plan(primary, plan, &mut read, roster.as_deref())
                        .map(|input| (input, None)),
                    None => files
                        .plan_synthesis_context(primary, &mut read, roster.as_deref())
                        .map(|(input, plan)| (input, Some(plan))),
                };
                let (input, plan) =
                    context.map_err(|error| in_step(error, |error| locate_error!(error, "synthesis.step.context")))?;
                read.check()?;
                files.journal.with_accounted_tx(|tx| {
                    journal::retain_verified(tx, input.primary())?;
                    if let Some(plan) = plan {
                        journal::store_plan(tx, &job, &encode_plan(&plan)?, &plan.context)?;
                    }
                    read.check()
                })?;
                let (analyzer, roster) = (analyzer.as_ref(), roster.as_deref());
                files.synthesize_input(&mut read, input, unchanged, analyzer, Some(&registration), roster).map(Some)
            })();
            match attempted {
                Ok(None) => {
                    files.journal.with_accounted_tx(|tx| journal::nothing_new(tx, &job))?;
                    let turn = SynthesisTurn::NothingNew { primary: job.primary };
                    Ok(CaptureWork::Committed(Attempt::Ended(turn)))
                }
                Ok(Some(Synthesized { output, kept, refused, refused_captures })) => {
                    // Once output commit is known, cancellation or an acknowledgement failure cannot erase it.
                    let limits = files.journal.limits().clone();
                    let lost = kept.lost();
                    let retired = files.journal.with_accounted_tx(|tx| {
                        journal::complete(tx, &job, &output)?;
                        for recorded in kept.hours.iter().filter_map(|hour| hour.recorded.as_ref()) {
                            waiting::save_hour(tx, &job.primary.capture.observation_id, recorded)?;
                        }
                        let pages = kept.hours.into_iter().flat_map(|hour| std::iter::once(hour.page).chain(hour.next));
                        ledger::save(tx, pages.collect(), &limits)?;
                        answers::save(tx, &kept.answers, &output.capture.observation_id, &kept.recorded_at, &limits)
                    });
                    // Later analyses say what they miss. It doesn't stop the queue.
                    let is_kept = retired.is_ok();
                    let queue_retired =
                        is_kept || files.journal.with_accounted_tx(|tx| journal::complete(tx, &job, &output)).is_ok();
                    let lost = lost.filter(|_| !is_kept && queue_retired);
                    let primary = job.primary;
                    let refused = refused.into_iter().map(Into::into).collect();
                    let turn =
                        SynthesisTurn::Committed { primary, output, queue_retired, lost, refused, refused_captures };
                    Ok(CaptureWork::Committed(Attempt::Ended(turn)))
                }
                Err(error) => {
                    if control.is_cancelled() {
                        return Err(locate_error!(CollectionStop::Cancelled.error()));
                    }
                    let stopped = control.check().err();
                    if stopped.is_none()
                        && error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::RecoveryRequired))
                    {
                        return Ok(deferred(SynthesisDeferral::NativeCaptureOwned));
                    }
                    // This try or an earlier one can have written the analysis without the queue knowing it. Then it counts,
                    // and only what later analyses need of it can be missing.
                    let written = files.written_output(&job.primary.capture.observation_id, &registration.key()?)?;
                    if let Some(output) = written {
                        files.journal.with_accounted_tx(|tx| journal::complete(tx, &job, &output))?;
                        let (primary, lost) = (job.primary, Some(LostMemory::IncidentAnswers));
                        let turn = SynthesisTurn::Committed {
                            primary,
                            output,
                            queue_retired: true,
                            lost,
                            refused: vec![],
                            refused_captures: vec![],
                        };
                        return Ok(CaptureWork::Committed(Attempt::Ended(turn)));
                    }
                    if stopped.is_none() && OutboxProblem::refused_for_room(&error) {
                        return Ok(deferred(SynthesisDeferral::QueueBackpressure));
                    }
                    if control.is_cancelled() {
                        return Err(locate_error!(CollectionStop::Cancelled.error()));
                    }
                    let error = stopped.unwrap_or(error);
                    // What is known about this try must survive the end of its time.
                    if CollectionStop::from_error(&error) == CollectionStop::TimedOut {
                        let connection = files.journal.capture(&job.primary.capture.observation_id)?.connection;
                        return Ok(CaptureWork::Committed(Attempt::OutOfTime(Late { job, connection })));
                    }
                    Ok(CaptureWork::Committed(Attempt::Ended(files.give_up(&job, &error)?)))
                }
            }
        })
        .await
    }
}

/// What became of the analysis that was due.
enum Attempt {
    Ended(SynthesisTurn),
    /// A limit of time says something about this machine and not about the sample, so nothing is decided yet.
    OutOfTime(Late),
}

/// It still waits in the queue.
struct Late {
    job: journal::Job<ContextPlan>,
    connection: String,
}

fn deferred(reason: SynthesisDeferral) -> CaptureWork<Attempt> {
    CaptureWork::Read(Attempt::Ended(SynthesisTurn::Deferred { reason }))
}

fn control(operation: OperationHandle, budget: CompletedCaptureBudget) -> Result<ReadControl> {
    budget.validate()?;
    let deadline = Instant::now()
        .checked_add(budget.timeout.min(operation.remaining()))
        .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
    let control = ReadControl::Operation { operation, deadline };
    control.check()?;
    Ok(control)
}

pub(crate) fn check_host_ready(
    conn: &crate::collector::outbox::repository::JournalRead<'_>,
    synthesis_registered: bool,
    request: &CollectionRequest,
) -> Result<()> {
    let configured = journal::registration(conn)?.is_some();
    if synthesis_registered && !configured {
        return Err(locate_error!(integrity()));
    }
    if !request.collection().is_local_output() && configured && !synthesis_registered {
        return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
    }
    Ok(())
}

impl Files {
    /// Takes the analysis off the queue without a result. The queue remembers that there was one.
    fn give_up(&mut self, job: &journal::Job<ContextPlan>, error: &culprit_model::Error) -> Result<SynthesisTurn> {
        self.journal.with_accounted_tx(|tx| journal::failed(tx, job, error.code))?;
        Ok(SynthesisTurn::Failed { primary: job.primary.clone(), code: error.code, rule: rule_of(error) })
    }

    /// `rules_change` joins the takeover if the queue worked by other rules until now.
    pub(in crate::collector) fn register_synthesis(
        &mut self,
        registration: &SynthesisRegistration,
        rules_change: impl FnOnce(&capture_journal::CaptureTx<'_>) -> Result<()>,
    ) -> Result<()> {
        if self.lifecycle.native_reservation_started() || !self.local_output_mutation_ready()? {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let headroom = MAX_DERIVED_OUTPUT_BYTES as u64 + CAPTURE_ALLOWANCE + MAX_REQUEST_BYTES as u64;
        if self.journal.limits().max_captures < 2 || self.journal.limits().max_bytes <= headroom + CAPTURE_ALLOWANCE {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        self.journal.with_accounted_tx(
            |tx| {
                if journal::install(tx, registration)? { rules_change(tx) } else { Ok(()) }
            },
        )?;
        self.extensions.set_synthesis_registered(true);
        Ok(())
    }
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
