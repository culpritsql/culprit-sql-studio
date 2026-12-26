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
use culprit_collector::failing::rule_of;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::MAX_DERIVED_OUTPUT_BYTES;
use tokio::time::Instant;
mod catalog;
mod context;
mod heads;
mod journal;
mod points;
use context::{decode_plan, encode_plan};
pub(crate) use journal::{before_remove, committed, pending};
pub(crate) use points::pin_diagnostic_history;

impl Outbox {
    /// Install the host's pure analyzer before its first source reservation. The durable policy and pending
    /// work survive restart; the executable callback and source authority are never serialized.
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
        self.delivery()
            .with_read_operation(control, worker_guard, move |files, control| {
                control.check()?;
                files.register_synthesis(&registration)?;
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
    pub async fn synthesize_pending(
        &self,
        automatic: &AutomaticSynthesis,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
    ) -> Result<SynthesisTurn> {
        let budget = automatic.budget();
        let control = control(operation, budget)?;
        let analyzer = automatic.analyzer()?;
        let roster = automatic.roster().cloned();
        let registration = automatic.registration().clone();
        control.check()?;
        self.with_read_operation(control, worker_guard, move |files, control| {
            if !files.local_output_mutation_ready()? {
                return Ok(CaptureWork::Read(SynthesisTurn::Deferred {
                    reason: SynthesisDeferral::NativeCaptureOwned,
                }));
            }
            if !files.extensions.synthesis_registered()
                || files.journal.with_conn(journal::registration)?.as_ref() != Some(&registration)
            {
                return Ok(CaptureWork::Read(SynthesisTurn::Deferred { reason: SynthesisDeferral::PolicyMismatch }));
            }
            let selected = files.journal.with_accounted_tx(|tx| {
                journal::backfill::<SnapshotDataset>(tx, &registration, &|| control.check())?;
                let job = journal::next(tx, &registration, decode_plan)?;
                control.check()?;
                Ok(job)
            })?;
            let Some(job) = selected else {
                return Ok(CaptureWork::Read(SynthesisTurn::Idle));
            };
            let attempted = (|| {
                let mut read = CompletedCaptureRead::synthesis_control(job.primary.clone(), budget, control.clone())?;
                let primary = files
                    .synthesis_capture(&mut read)
                    .map_err(|error| in_step(error, |error| locate_error!(error, "synthesis.step.sample")))?;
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
                files.synthesize_input(&mut read, input, analyzer.as_ref(), Some(&registration), roster.as_deref())
            })();
            match attempted {
                Ok(Synthesized { output, kept, refused }) => {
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
                        answers::save(tx, &kept.answers, &kept.recorded_at, &limits)
                    });
                    // Later analyses say what they miss. It doesn't stop the queue.
                    let is_kept = retired.is_ok();
                    let queue_retired =
                        is_kept || files.journal.with_accounted_tx(|tx| journal::complete(tx, &job, &output)).is_ok();
                    let lost = lost.filter(|_| !is_kept && queue_retired);
                    let primary = job.primary;
                    let refused = refused.into_iter().map(Into::into).collect();
                    let turn = SynthesisTurn::Committed { primary, output, queue_retired, lost, refused };
                    Ok(CaptureWork::Committed(turn))
                }
                Err(error) => {
                    if control.is_cancelled() {
                        return Err(locate_error!(CollectionStop::Cancelled.error()));
                    }
                    let stopped = control.check().err();
                    if stopped.is_none()
                        && error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::RecoveryRequired))
                    {
                        return Ok(CaptureWork::Read(SynthesisTurn::Deferred {
                            reason: SynthesisDeferral::NativeCaptureOwned,
                        }));
                    }
                    // An allocated local output may already be durably complete even if its caller lost a receipt.
                    // Keep the job for the existing recovery/idempotence owner; never record a guessed failure.
                    if files.synthesis_output_started(&job.primary.capture.observation_id)? {
                        return Err(stopped.unwrap_or(error));
                    }
                    if stopped.is_none() && OutboxProblem::refused_for_room(&error) {
                        return Ok(CaptureWork::Read(SynthesisTurn::Deferred {
                            reason: SynthesisDeferral::QueueBackpressure,
                        }));
                    }
                    // No output owner exists and canonical/native work has already returned. Only the
                    // bounded terminal transaction remains; it cannot restart a read or renew its allowance.
                    if control.is_cancelled() {
                        return Err(locate_error!(CollectionStop::Cancelled.error()));
                    }
                    let failure = stopped.unwrap_or(error);
                    files.journal.with_accounted_tx(|tx| journal::failed(tx, &job, failure.code))?;
                    // This is a known FAILED metadata commit, never a successful diagnosis. Its receipt
                    // must survive the read deadline just as a known output commit survives cancellation.
                    let (code, rule) = (failure.code, rule_of(&failure));
                    Ok(CaptureWork::Committed(SynthesisTurn::Failed { primary: job.primary, code, rule }))
                }
            }
        })
        .await
    }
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
    pub(in crate::collector) fn register_synthesis(&mut self, registration: &SynthesisRegistration) -> Result<()> {
        if self.lifecycle.native_reservation_started() || !self.local_output_mutation_ready()? {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let headroom = MAX_DERIVED_OUTPUT_BYTES as u64 + CAPTURE_ALLOWANCE + MAX_REQUEST_BYTES as u64;
        if self.journal.limits().max_captures < 2 || self.journal.limits().max_bytes <= headroom + CAPTURE_ALLOWANCE {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        self.journal.with_accounted_tx(|tx| journal::install(tx, registration))?;
        self.extensions.set_synthesis_registered(true);
        Ok(())
    }
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
