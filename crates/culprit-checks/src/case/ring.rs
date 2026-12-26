//! Sessions that wait for each other in a ring. A deadlock is one, and nobody in it is the head.
//!
//! Each of them asked for something that the next one had. So the statement that waited is one part of the ring, no matter
//! whom the server ended. Which statement got the other lock is another question, and a ring doesn't answer it.
use super::{DerivedParticipants, DerivedRelation, DerivedWhen, Statement, merge::add_statement};
use culprit_protocol::derived_diagnosis::participants::{DerivedReason, DerivedStatementSupport};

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
        for known in std::mem::take(&mut entry.statements) {
            match took_part(known, &rings) {
                // It can stand there already, from an earlier answer about the same ring.
                member @ Statement::InRing { .. } => add_statement(&mut entry.statements, member),
                other => entry.statements.push(other),
            }
        }
    }
}

fn took_part(known: Statement, rings: &[DerivedWhen]) -> Statement {
    let (Statement::Suffered { statement } | Statement::Current { statement }) = &known else { return known };
    let waited = |when: &&DerivedWhen| statement.observed_at.as_deref().is_some_and(|at| when.is_look_at(at));
    match rings.iter().find(waited) {
        Some(when) => {
            Statement::InRing { statement: statement.clone(), relations: vec![DerivedRelation::at(when.clone())] }
        }
        None => known,
    }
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
