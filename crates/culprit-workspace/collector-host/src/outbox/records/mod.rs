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
use rusqlite::{Connection, OptionalExtension, Transaction, params};

fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}

fn capacity() -> culprit_model::Error {
    problem(OutboxProblem::Capacity)
}
