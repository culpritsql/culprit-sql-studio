//! Who has the lock for which a session waits in `GET_LOCK()`, if the server's list of metadata locks doesn't say it. That
//! works without the Performance Schema and needs no right.
use super::{deadlocks::BlockingEvidence, live::LiveRows};
use crate::{
    activity::waits_for_the_application,
    application_locks::{AwaitedLock, MAX_QUESTIONS, MODE, RESOURCE, WAITING_SQL, holders_query},
    reads::{
        Flavor, native,
        native::locks::LiveLockWait,
        session::{QueryRead, Rec, Value, query, query_with},
        sources::METADATA_LOCKS,
    },
};
use culprit_model::{Coverage, GrammarProfile, Result};
use std::collections::HashMap;

/// Asks for the lock of every session that nobody is known to block. The rows are older than this question, so a session is
/// asked again what it waits for. Unless it's still the same lock, its blocker is only likely.
pub async fn add_holders(
    reader: &mut impl QueryRead,
    live: &LiveRows,
    blocking: &mut BlockingEvidence,
    flavor: Flavor,
    grammar: &GrammarProfile,
) {
    let mut coverage = Coverage::default();
    let mut awaited = coverage.read(&METADATA_LOCKS, awaited_locks(&live.rows, grammar)).unwrap_or_default();
    awaited.retain(|session, _| !blocking.blockers.contains_key(&session.to_string()));
    if !awaited.is_empty()
        && let Some(holders) = coverage.read(&METADATA_LOCKS, holders(reader, awaited.values()).await)
        && !holders.is_empty()
    {
        let after = query(reader, WAITING_SQL).await.and_then(|rows| awaited_locks(&rows, grammar));
        let after = coverage.read(&METADATA_LOCKS, after).unwrap_or_default();
        for (session, lock) in &awaited {
            // Whoever has it itself got it in the meantime.
            let Some((_, holder)) = holders.iter().find(|(name, holder)| name == lock.name() && holder != session)
            else {
                continue;
            };
            let id = session.to_string();
            blocking.blockers.insert(id.clone(), holder.to_string());
            if !lock.is_only_one || after.get(session) != Some(lock) {
                blocking.likely.insert(id.clone());
            }
            let (mode, resource) = (Some(MODE.into()), Some(RESOURCE.into()));
            blocking.locks.push(LiveLockWait { session: id, mode, resource, object: None, index: None });
        }
    }
    // The first look at the locks may have said the same already.
    for note in super::deadlocks::notes(coverage, Some(flavor)) {
        if !blocking.notes.contains(&note) {
            blocking.notes.push(note);
        }
    }
}

/// Which lock each session waits for in `GET_LOCK()`, if its statement says that.
fn awaited_locks(rows: &[Rec], grammar: &GrammarProfile) -> Result<HashMap<u64, AwaitedLock>> {
    let mut awaited = HashMap::new();
    for row in rows.iter().filter(|row| row.text("state").is_some_and(|state| waits_for_the_application(&state))) {
        if let Some(lock) = row.text("info").and_then(|sql| AwaitedLock::of(&sql, grammar)) {
            awaited.insert(native::integer(row, "id")?, lock);
        }
    }
    Ok(awaited)
}

/// Each lock's name with the session that has it. A whole queue asks for one name.
async fn holders(
    reader: &mut impl QueryRead,
    awaited: impl Iterator<Item = &AwaitedLock>,
) -> Result<Vec<(String, u64)>> {
    let mut names: Vec<_> = awaited.map(AwaitedLock::name).collect();
    names.sort_unstable();
    names.dedup();
    names.truncate(MAX_QUESTIONS);
    let bound = names.iter().zip(0..).flat_map(|(name, number)| [Value::UInt(number), Value::from(*name)]).collect();
    let rows = query_with(reader, &holders_query(names.len())?, bound).await?;
    rows.iter()
        .map(|row| {
            let number = usize::try_from(native::integer(row, "asked")?).map_err(|_| native::invalid())?;
            let name = names.get(number).ok_or_else(native::invalid)?;
            Ok(((*name).to_owned(), native::integer(row, "holder")?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::testing::{Read, complete};
    use culprit_protocol::CollectionStop;

    const ALONE: &str = "SELECT GET_LOCK('order 4711', 30)";

    fn waits(id: u64, sql: &str) -> Rec {
        Rec::from_values(vec![("id", id.into()), ("state", "User lock".into()), ("info", sql.into())])
    }

    fn has(asked: u64, holder: u64) -> Rec {
        Rec::from_values(vec![("asked", asked.into()), ("holder", holder.into())])
    }

    /// Who blocks each session, whether that's only likely, and how many notes there are.
    fn blockers(rows: Vec<Rec>, replies: Vec<Result<Vec<Rec>>>) -> (Vec<(String, String, bool)>, usize, Read) {
        let live = LiveRows::of(rows);
        let mut blocking = BlockingEvidence::default();
        let mut reader = Read::with(replies);
        complete(add_holders(
            &mut reader,
            &live,
            &mut blocking,
            Flavor::Mysql,
            culprit_mysql_portable::PROFILE.grammar(),
        ));
        assert!(reader.replies.is_empty());
        assert_eq!(blocking.locks.len(), blocking.blockers.len());
        let BlockingEvidence { blockers, likely, notes, .. } = blocking;
        let mut named: Vec<_> = blockers.into_iter().map(|(id, by)| (id.clone(), by, likely.contains(&id))).collect();
        named.sort();
        (named, notes.len(), reader)
    }

    fn named(id: u64, by: u64, is_likely: bool) -> (String, String, bool) {
        (id.to_string(), by.to_string(), is_likely)
    }

    #[test]
    fn a_whole_queue_is_one_question_about_the_name_that_its_statements_say() {
        let queue = || vec![waits(8, ALONE), waits(9, ALONE), waits(10, "DO GET_LOCK('order 4712', 5)")];
        let (blockers, notes, reader) = blockers(queue(), vec![Ok(vec![has(0, 7), has(1, 6)]), Ok(queue())]);
        assert_eq!(blockers, [named(10, 6, false), named(8, 7, false), named(9, 7, false)]);
        let (sql, bound, _) = &reader.queries[0];
        assert_eq!(bound, &[Value::UInt(0), "order 4711".into(), Value::UInt(1), "order 4712".into()]);
        assert!(!sql.contains("471"));
        assert_eq!((reader.queries[1].0.as_str(), notes), (WAITING_SQL, 0));
    }

    /// The lock can have another owner by now.
    #[test]
    fn a_blocker_is_only_likely_unless_the_session_still_waits_for_the_same_lock() {
        let gone = CollectionStop::TimedOut.error();
        for (after, is_likely, notes) in [
            (Ok(vec![waits(8, ALONE)]), false, 0),
            (Ok(vec![waits(8, "SELECT GET_LOCK('order 4712', 30)")]), true, 0),
            (Ok(vec![]), true, 0),
            (Err(gone), true, 1),
        ] {
            let (blockers, said, _) = blockers(vec![waits(8, ALONE)], vec![Ok(vec![has(0, 7)]), after]);
            assert_eq!((blockers, said), (vec![named(8, 7, is_likely)], notes));
        }
        let more = "UPDATE items SET price=1 WHERE GET_LOCK('order 4711', 30)=1";
        let (likely, ..) = blockers(vec![waits(8, more)], vec![Ok(vec![has(0, 7)]), Ok(vec![waits(8, more)])]);
        assert_eq!(likely, [named(8, 7, true)]);
    }

    #[test]
    fn nobody_is_named_for_a_lock_that_is_free_or_that_the_session_got_or_whose_name_is_unknown() {
        assert_eq!(blockers(vec![waits(8, ALONE)], vec![Ok(vec![])]).0, []);
        assert_eq!(blockers(vec![waits(8, ALONE)], vec![Ok(vec![has(0, 8)]), Ok(vec![])]).0, []);
        assert_eq!(blockers(vec![waits(8, "SELECT GET_LOCK(?, 30)")], vec![]).0, []);
        let (nobody, notes, _) = blockers(vec![waits(8, ALONE)], vec![Err(CollectionStop::TimedOut.error())]);
        assert_eq!((nobody, notes), (vec![], 1));
    }

    #[test]
    fn a_right_that_both_looks_at_the_locks_lack_is_named_once() {
        let denied = || Err(culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, "access denied"));
        let mut first = Coverage::default();
        assert!(first.read(&METADATA_LOCKS, denied() as Result<Vec<Rec>>).is_none());
        let mut blocking = BlockingEvidence {
            notes: super::super::deadlocks::notes(first, Some(Flavor::Mariadb)),
            ..Default::default()
        };
        let said = blocking.notes.clone();
        assert_eq!(said.len(), 1);
        let (live, mut reader) = (LiveRows::of(vec![waits(8, ALONE)]), Read::with(vec![denied()]));
        let grammar = culprit_mysql_portable::PROFILE.grammar();
        complete(add_holders(&mut reader, &live, &mut blocking, Flavor::Mariadb, grammar));
        assert!(reader.replies.is_empty());
        assert_eq!(blocking.notes, said);
    }
}
