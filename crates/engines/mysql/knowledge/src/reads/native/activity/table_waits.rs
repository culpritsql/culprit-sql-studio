//! For whom the sessions of a poll wait that wait for the definition of a table, or for another metadata lock. A change of a
//! table that waits for a forgotten transaction makes everybody wait who comes later.
use super::{
    MysqlActivityPoint,
    row_waits::{Lock, is_worth_asking, name},
};
use crate::{
    lock_capture::{
        Proof, metadata_locks_not_listed,
        queues::MAX_ROWS,
        table_queues::{self, TableQueues, TableWait},
    },
    reads::{native::metadata::Metadata, session::QueryRead},
};
use culprit_model::{Counter, Result, coverage::UnreadAnswer};
use culprit_protocol::{
    ActivityWaitOwner,
    activity::{ActivityBlockingStatus, UnknownWaitOwner},
};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
};

/// What a poll still has to find out about them.
#[derive(Default)]
pub struct TableWaits {
    /// Their places in the poll.
    waiters: Vec<usize>,
}

impl TableWaits {
    pub(super) fn new(waiters: Vec<usize>) -> Self {
        Self { waiters }
    }

    /// Names whoever is in front of them in the `rows` of the poll. Says why if there's no answer.
    pub async fn ask<R: QueryRead>(
        self,
        reader: &mut R,
        meta: &Metadata,
        rows: &mut [MysqlActivityPoint],
    ) -> Option<UnreadAnswer> {
        if !is_worth_asking(self.waiters.iter().map(|at| &rows[*at])) {
            return None;
        }
        self.read(reader, meta, rows).await.err().map(|error| UnreadAnswer::because_of(&error))
    }

    async fn read<R: QueryRead>(self, reader: &mut R, meta: &Metadata, rows: &mut [MysqlActivityPoint]) -> Result<()> {
        let (flavor, version) = (meta.connection.flavor, &meta.connection.version);
        let waiting: BTreeSet<_> = self.waiters.iter().filter_map(|at| thread(&rows[*at])).collect();
        let open_for: HashMap<u64, Counter> =
            rows.iter().filter_map(|row| Some((thread(row)?, row.transaction_age_ms?))).collect();
        // The transaction that has been open longest is the one that somebody forgot.
        let rank = |thread: u64| Reverse(open_for.get(&thread).copied());
        let answer = reader.read(&table_queues::sql(flavor, version), vec![], MAX_ROWS).await?;
        let queues = table_queues::decode(&answer, flavor, version, &waiting, rank)?;
        for at in self.waiters {
            let row = &mut rows[at];
            match (&queues, thread(row)) {
                (None, _) => is_not_listed(row),
                (Some(queues), Some(thread)) if queues.unlisted.contains(&thread) => is_not_listed(row),
                (Some(TableQueues { waits, cut, .. }), Some(thread)) => {
                    if let Some(wait) = waits.get(&thread) {
                        show(row, wait, !cut);
                    }
                }
                (Some(_), None) => {}
            }
        }
        if queues.is_none() { Err(metadata_locks_not_listed().into_error()) } else { Ok(()) }
    }
}

fn thread(row: &MysqlActivityPoint) -> Option<u64> {
    row.key.session.generation.parse().ok()
}

/// The server itself says that its list doesn't have this lock.
fn is_not_listed(row: &mut MysqlActivityPoint) {
    let native_id = row.state.clone();
    if let Some(wait) = &mut row.wait {
        wait.owners = vec![ActivityWaitOwner::Unknown { native_id, reason: UnknownWaitOwner::NotListed }];
    }
}

fn show(row: &mut MysqlActivityPoint, wait: &TableWait, is_whole: bool) {
    let lock = Lock {
        place: Some(wait.place.clone()),
        kind: wait.kind.clone(),
        object: wait.object.clone(),
        index: None,
        mode: wait.mode.clone(),
    };
    lock.show(row);
    let names_everybody = name(row, &wait.ahead.iter().collect::<Vec<_>>());
    row.blocking_status = match wait.proof {
        Some(Proof::Listed) if names_everybody && is_whole => ActivityBlockingStatus::Known,
        Some(Proof::OnlyCandidate) if names_everybody && is_whole => ActivityBlockingStatus::OnlyCandidate,
        _ => ActivityBlockingStatus::Unknown,
    };
}

#[cfg(test)]
mod tests;
