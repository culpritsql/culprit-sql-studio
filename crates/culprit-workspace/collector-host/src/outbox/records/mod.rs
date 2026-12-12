//! Durable records belonging to the workflows that participate in the capture journal.
pub(crate) mod diagnostics;
pub(crate) mod heads;
pub(crate) mod outputs;
pub(crate) mod qualifications;
pub(crate) mod queue;
pub(crate) mod registration;

use super::{problem, repository, storage};
use crate::failure::journal_failure;
use culprit_model::{
    Result,
    error_detail::{DeliveryProblem, OutboxProblem},
    locate_error,
};
use repository::{CaptureTx, JournalRead};
use rusqlite::{OptionalExtension, params};

fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}

fn capacity() -> culprit_model::Error {
    problem(OutboxProblem::Capacity)
}

/// Schema and charge ownership are inseparable. Every journal, including an inspection,
/// accounts for all durable participants regardless of the native adapter installed.
pub(super) const SCHEMAS: &[&str] = &[diagnostics::SCHEMA, qualifications::SCHEMA, outputs::SCHEMA, queue::SCHEMA];

pub(super) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    [
        diagnostics::charged_bytes(conn)?,
        qualifications::charged_bytes(conn)?,
        outputs::charged_bytes(conn)?,
        queue::charged_bytes(conn)?,
    ]
    .into_iter()
    .try_fold(0_u64, |total, charge| total.checked_add(charge).ok_or_else(|| locate_error!(capacity())))
}
