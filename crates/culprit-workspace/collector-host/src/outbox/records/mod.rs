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
use repository::{CaptureTx, JournalRead, charges::Charge};
use rusqlite::{OptionalExtension, params};

fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}

fn capacity() -> culprit_model::Error {
    problem(OutboxProblem::Capacity)
}

/// Schema and charge ownership are inseparable. Every journal accounts for all durable participants
/// regardless of the native adapter installed. Connection control keeps its columns in the capture's own row.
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

pub(super) const CHARGES: &[&[Charge]] = &[
    file_feeds::CHARGES,
    connection_control::CHARGES,
    diagnostics::CHARGES,
    qualifications::CHARGES,
    outputs::CHARGES,
    queue::CHARGES,
    heads::CHARGES,
    ledger::CHARGES,
    answers::CHARGES,
    service::CHARGES,
];
