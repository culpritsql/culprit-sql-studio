//! Durable records belonging to the workflows that participate in the capture journal.
pub mod answers;
pub mod connection_control;
pub mod diagnostics;
pub mod file_feeds;
pub mod heads;
pub mod ledger;
pub mod outputs;
pub mod qualifications;
pub mod queue;
pub mod registration;
pub mod service;

use super::{problem, repository};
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
/// Connection control keeps its columns in the capture's own row.
pub(super) const SCHEMAS: &[&str] = &[
    file_feeds::SCHEMA,
    diagnostics::SCHEMA,
    qualifications::SCHEMA,
    outputs::SCHEMA,
    queue::SCHEMA,
    heads::SCHEMA,
    ledger::SCHEMA,
    answers::SCHEMA,
    service::SCHEMA,
];

pub(super) fn charged_bytes(conn: &JournalRead<'_>) -> Result<u64> {
    [
        file_feeds::charged_bytes(conn)?,
        connection_control::charged_bytes(conn)?,
        diagnostics::charged_bytes(conn)?,
        qualifications::charged_bytes(conn)?,
        outputs::charged_bytes(conn)?,
        queue::charged_bytes(conn)?,
        heads::charged_bytes(conn)?,
        ledger::charged_bytes(conn)?,
        answers::charged_bytes(conn)?,
        service::charged_bytes(conn)?,
    ]
    .into_iter()
    .try_fold(0_u64, |total, charge| total.checked_add(charge).ok_or_else(|| locate_error!(capacity())))
}
