//! The change that an idle session made with its last batch.
//!
//! A deployment tool often opens its transaction in a batch of its own and changes a procedure in the next one. Then the
//! transaction is older than the last batch, and nothing proves which batch took the lock. But if the last one changes
//! exactly the object that the others wait for, it is probably the one. An earlier batch can have changed it too.
use super::locked_objects::locked_database;
use super::takers::ChainEnd;
use culprit_model::{ActivityKey, plan::DefinitionPayload};
use culprit_mssql_portable::object_changes::changes_object;
use culprit_protocol::activity::{ChainAnswer, LockTaker};
use culprit_protocol::derived_diagnosis::participants::DerivedUnproven;

/// Costs no query. The other answers have the text of the batch, the lock and the name of its object.
pub(super) fn name_last_changes(ends: &[ChainEnd], answers: &mut [ChainAnswer]) {
    let idle = ends.iter().map(ChainEnd::asked).filter(|end| end.last_request().is_some());
    let changed = idle.map(|end| &end.key).filter(|end| changed_by_last_batch(end, answers));
    let changed = changed.cloned().collect::<Vec<_>>();
    for answer in answers.iter_mut().filter(|answer| changed.contains(&answer.key)) {
        answer.lock = Some(LockTaker::LastRequestChangesObject);
    }
}

fn changed_by_last_batch(end: &ActivityKey, answers: &[ChainAnswer]) -> bool {
    let Some(ChainAnswer {
        lock: Some(LockTaker::Unknown { reason: DerivedUnproven::EarlierStatements }),
        held: Some(held),
        code: Some(code),
        ..
    }) = answers.iter().find(|answer| answer.key == *end)
    else {
        return false;
    };
    let Some(DefinitionPayload::Available { text, .. }) = code.batch() else { return false };
    let database = code.identity.qualifier("database_id").and_then(|id| id.parse().ok());
    let mut objects = answers.iter().filter_map(|other| other.waited_for.as_ref());
    held.mode.as_ref().is_some_and(|mode| mode.changes_object)
        // The same name in another database is another object.
        && database.is_some()
        && database == locked_database(&held.resource.native.id)
        && objects.any(|object| object.resource == held.resource && changes_object(text, &object.name))
}

#[cfg(test)]
mod tests;
