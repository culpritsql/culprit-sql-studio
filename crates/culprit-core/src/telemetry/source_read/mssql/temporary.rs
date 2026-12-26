//! Authenticate the cleanup receipt, source question and full task roster before native interpretation.
use super::TelemetryRecord;
use crate::facts::MssqlFact;
use crate::telemetry::TaskSpaceObservation;
use crate::telemetry::source_read::{IncidentJournal, VerifiedRead, invalid};
use culprit_model::error::Result;
use culprit_mssql::source_read::temporary::MAX_TEMPORARY_ANSWER_TASKS;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_protocol::own_followups::{AnswerFact, FreshRead};

/// A task population is attributable only to the original cleanup observation.
pub(super) fn temporary_resources(fresh: FreshRead<'_, IncidentJournal>) -> Result<TemporaryResourceAnswer> {
    let TelemetryRecord::Operational(row) = fresh.original else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let (_, boundary) = row.cleanup_boundary().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let tasks = task_rows(&fresh.read)?;
    TemporaryResourceAnswer::from_tasks(fresh.read.receipts, boundary, &tasks)
}

pub(super) fn task_rows<'a>(read: &VerifiedRead<'a>) -> Result<Vec<AnswerFact<'a, TaskSpaceObservation>>> {
    read.facts_up_to(MAX_TEMPORARY_ANSWER_TASKS, |fact| {
        if let MssqlFact::TaskSpace(point) = fact { Some(&**point) } else { None }
    })
}
