//! A line in front of a lock. Somebody has the lock, somebody else asks for one that doesn't go with it, and everybody who
//! comes later stands behind that request, even if their own locks would go with the first one.
//!
//! Whoever stands in line made the others wait and had nothing that they needed. So its statement is never responsible, and
//! a reader still has to hear of it: if it gives up, the others go on.
use super::{DerivedActor, DerivedParticipant, DerivedParticipants, DerivedWhen, Statement, ring::took_part};
use culprit_model::ActivityKey;

/// The others stood in line behind what this request waited with at that moment.
pub(crate) fn stood_in_line(read: &mut DerivedParticipants, request: &ActivityKey, when: &DerivedWhen) {
    let is_it =
        |entry: &&mut DerivedParticipant| matches!(&entry.actor, Some(DerivedActor::Activity(key)) if key == request);
    for entry in read.entries.iter_mut().filter(is_it) {
        took_part(entry, std::slice::from_ref(when), |statement, relations| Statement::InLine { statement, relations });
    }
}
