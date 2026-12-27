//! Sessions that wait for each other in a ring. A deadlock is one, and nobody in it is the head.
//!
//! Each of them asked for something that the next one had. So the statement that waited is one part of the ring, no matter
//! whom the server ended. Which statement got the other lock is another question, and a ring doesn't answer it.
use super::{DerivedParticipant, DerivedParticipants, DerivedRelation, DerivedWhen, Statement, merge::add_statement};
use culprit_protocol::derived_diagnosis::participants::{DerivedReason, DerivedStatement, DerivedStatementSupport};

/// What each member of a ring waited with took part in it. A reading is asked before it joins others: the same statement can
/// have run at several looks, and then its own time is only one of them.
pub(super) fn judge(read: &mut DerivedParticipants) {
    let rings: Vec<Vec<DerivedWhen>> = read
        .entries
        .iter()
        .map(|entry| {
            let times = entry.roles.iter().map(|at| &at.when);
            times.filter(|when| read.waits_in_ring(entry.id(), when)).cloned().collect()
        })
        .collect();
    for (entry, rings) in read.entries.iter_mut().zip(rings).filter(|(_, rings)| !rings.is_empty()) {
        took_part(entry, &rings, |statement, relations| Statement::InRing { statement, relations });
    }
}

/// What it waited with, or only ran, at one of these moments is a `part` of what happened then. The server doesn't need to
/// have a name for the statement.
pub(super) fn took_part(
    entry: &mut DerivedParticipant,
    moments: &[DerivedWhen],
    part: impl Fn(DerivedStatement, Vec<DerivedRelation>) -> Statement,
) {
    for known in std::mem::take(&mut entry.statements) {
        match moment_of(&known, moments) {
            Some((statement, when)) => {
                add_statement(&mut entry.statements, part(statement, vec![DerivedRelation::at(when)]));
            }
            // It can stand there already, from an earlier answer about the same moment.
            None if matches!(known, Statement::InRing { .. } | Statement::InLine { .. }) => {
                add_statement(&mut entry.statements, known);
            }
            None => entry.statements.push(known),
        }
    }
}

fn moment_of(known: &Statement, moments: &[DerivedWhen]) -> Option<(DerivedStatement, DerivedWhen)> {
    let is_one_of_them = |when: &DerivedWhen| moments.iter().any(|moment| moment.is_same(when));
    let statement = match known {
        Statement::Suffered { statement } | Statement::Current { statement } => statement,
        Statement::InLine { statement, relations } if relations.iter().all(|at| is_one_of_them(&at.when)) => statement,
        _ => return None,
    };
    let at = statement.observed_at.as_deref()?;
    moments.iter().find(|when| when.is_look_at(at)).map(|when| (statement.clone(), when.clone()))
}

/// What waited, or only ran, at that moment becomes a candidate for it. That it waited too stays in what the session did.
pub(crate) fn may_be_responsible(known: &mut Statement, why: DerivedStatementSupport, when: &DerivedWhen) {
    if let Statement::Suffered { statement } | Statement::Current { statement } = known {
        let support = vec![DerivedReason { why, relations: vec![DerivedRelation::at(when.clone())] }];
        *known = Statement::Supported { statement: statement.clone(), support };
    }
}

#[cfg(test)]
mod tests;
