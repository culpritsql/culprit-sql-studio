//! Automatic work remains local and serialized by the existing Files owner. Native authority is unchanged.
use super::capture::SynthesisCapture;
use crate::failure::journal_failure;
use crate::outbox::{
    CAPTURE_ALLOWANCE, CompletedCaptureBudget, Files, MAX_REQUEST_BYTES, Outbox, OutboxDelivery,
    artifacts::VerificationObserver,
    completed_capture::{CaptureWork, CompletedCaptureRead, ReadControl},
    problem, repository as capture_journal, storage,
};
use crate::synthesis::*;
use culprit_model::locate_error;
use culprit_model::{Result, limits::OperationHandle};
use tokio::time::Instant;
mod catalog;
mod context;
mod heads;
mod journal;
mod points;
use context::{ContextPlan, decode_plan, encode_plan};
pub(crate) use journal::{SCHEMA, archived, before_remove, charged_bytes, committed, reserve_allowance};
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
            let max_captures = files.journal.limits.max_captures;
            files
                .journal
                .with_conn(|conn| journal::backlog(conn, max_captures, &|| control.check()))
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
            files.journal.with_conn_mut(|conn| journal::backfill(conn, &registration, &|| control.check()))?;
            let Some(job) = files.journal.with_conn(|conn| journal::next(conn, &registration))? else {
                return Ok(CaptureWork::Read(SynthesisTurn::Idle));
            };
            let attempted = (|| {
                let mut read = CompletedCaptureRead::synthesis_control(job.primary.clone(), budget, control.clone())?;
                let primary = files.synthesis_capture(&mut read)?;
                let (input, plan) = match &job.plan {
                    Some(plan) => (files.replay_synthesis_plan(primary, plan, &mut read, roster.as_deref())?, None),
                    None => {
                        let (input, plan) = files.plan_synthesis_context(primary, &mut read, roster.as_deref())?;
                        (input, Some(plan))
                    }
                };
                read.check()?;
                files.journal.with_conn_mut(|conn| journal::retain_verified(conn, input.primary()))?;
                if let Some(plan) = plan {
                    files.journal.with_conn_mut(|conn| journal::store_plan(conn, &job, &plan))?;
                }
                files.synthesize_input(&mut read, input, analyzer.as_ref(), Some(&registration), roster.as_deref())
            })();
            match attempted {
                Ok(output) => {
                    // Once output commit is known, cancellation or an acknowledgement failure cannot erase it.
                    let queue_retired =
                        files.journal.with_conn_mut(|conn| journal::complete(conn, &job, &output)).is_ok();
                    Ok(CaptureWork::Committed(SynthesisTurn::Committed { primary: job.primary, output, queue_retired }))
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
                    if stopped.is_none()
                        && error.detail == Some(culprit_model::ErrorDetail::Outbox(OutboxProblem::Capacity))
                    {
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
                    files.journal.with_conn_mut(|conn| journal::failed(conn, &job, failure.code))?;
                    // This is a known FAILED metadata commit, never a successful diagnosis. Its receipt
                    // must survive the read deadline just as a known output commit survives cancellation.
                    Ok(CaptureWork::Committed(SynthesisTurn::Failed { primary: job.primary, code: failure.code }))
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
    conn: &rusqlite::Connection,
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
    fn register_synthesis(&mut self, registration: &SynthesisRegistration) -> Result<()> {
        if self.lifecycle.native_reservation_started() || !self.local_output_mutation_ready()? {
            return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
        }
        let headroom = MAX_DERIVED_OUTPUT_BYTES as u64 + CAPTURE_ALLOWANCE + MAX_REQUEST_BYTES as u64;
        if self.journal.limits.max_captures < 2 || self.journal.limits.max_bytes <= headroom + CAPTURE_ALLOWANCE {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        self.journal.with_conn_mut(|conn| journal::install(conn, registration))?;
        self.extensions.set_synthesis_registered(true);
        Ok(())
    }
    fn synthesis_output_started(&self, primary: &str) -> Result<bool> {
        self.journal.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM synthesized_outputs WHERE primary_observation_id=?1)",
                [primary],
                |row| row.get(0),
            )
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        })
    }
}

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
