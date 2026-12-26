//! In which queue a query waits for memory, or from which one it has some. Each resource pool has two of them, one only for
//! small queries, and only those in the same queue compete.
//!
//! Azure SQL Database hides the pool, and a login without the right gets no queue at all. Then the workload group of the
//! request can stand for the pool, because all requests of a group are in the same one. That follows from the documentation
//! and not from an answer of the server, so it's likely and not proven.
use culprit_model::{Counter, NativeIdentity};
use culprit_protocol::activity::MemoryQueue;
use std::collections::BTreeSet;

const KIND: &str = "kind";
const OF_POOL: &str = "sql-server-resource-governor";
const OF_GROUP: &str = "sql-server-resource-governor-group";
/// The queue for everything that isn't small. The number of the other one is 1.
/// <https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-resource-semaphores-transact-sql>
const REGULAR: &str = "0";
/// The queue for small queries takes only those that ask for less than 5 MB, as the same page says. SQL Server 2022 did so
/// in a test: it sent queries with up to 3,968 KB there, and none with 5,264 KB or more.
const NEVER_SMALL_BYTES: u64 = 5 * 1_024 * 1_024;
/// SQL Server counts its workload groups from 1, so this is no group.
const NO_GROUP: &str = "0";

/// What the server says about the place of one query in these queues.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuePlace {
    pool: Option<String>,
    group: Option<String>,
    semaphore: Option<String>,
}

impl QueuePlace {
    /// `group` is that of the request, because the server hides it together with the pool.
    pub fn new(pool: Option<String>, group: Option<String>, semaphore: Option<String>) -> Self {
        Self { pool, group: group.filter(|group| group != NO_GROUP), semaphore }
    }

    /// Of a request of which only its own row is known. If it `waits`, it does so with the wait type of the queue for
    /// everything that isn't small, because the other queue has a wait type of its own.
    pub fn of_request(group: Option<String>, waits: bool, reserved_bytes: Counter) -> Self {
        let is_regular = waits || reserved_bytes.get() >= NEVER_SMALL_BYTES;
        Self::new(None, group, is_regular.then(|| REGULAR.into()))
    }

    /// The same request, after the server has said more about this query. If it names neither, it hasn't.
    pub fn answered(&self, pool: Option<String>, semaphore: Option<String>) -> Self {
        if pool.is_none() && semaphore.is_none() {
            return self.clone();
        }
        Self { pool, group: self.group.clone(), semaphore }
    }
}

/// How one read tells the queues apart. It does so in the same way for everybody that it shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Queues {
    /// The server names the pools.
    OfPools,
    /// It names none, and everybody who waits is in this group. Whether other groups share its pool isn't known.
    OfGroup(String),
    Unknown,
}

impl Queues {
    /// From all queries that the read shows, each with whether it waits.
    pub fn of<'p>(seen: impl IntoIterator<Item = (&'p QueuePlace, bool)>) -> Self {
        let mut waiting = BTreeSet::new();
        for (place, waits) in seen {
            if place.pool.is_some() {
                return Self::OfPools;
            }
            if waits {
                waiting.insert(place.group.as_ref());
            }
        }
        match waiting.into_iter().collect::<Vec<_>>()[..] {
            [Some(group)] => Self::OfGroup(group.clone()),
            _ => Self::Unknown,
        }
    }

    /// `None` if nobody knows with whom the query competes.
    pub fn resource(&self, place: &QueuePlace) -> Option<NativeIdentity> {
        let (id, kind) = match self {
            Self::OfPools => (place.pool.as_ref()?, OF_POOL),
            Self::OfGroup(group) => (place.group.as_ref().filter(|own| *own == group)?, OF_GROUP),
            Self::Unknown => return None,
        };
        let queue = NativeIdentity::new(id).qualified("resource_semaphore_id", place.semaphore.as_ref()?);
        Some(queue.qualified(KIND, kind))
    }
}

/// Whether the server named the pool, or only a group stands for it.
pub fn is_concluded(resource: &NativeIdentity) -> bool {
    resource.qualifiers.get(KIND).is_some_and(|kind| kind == OF_GROUP)
}

pub fn memory_queue(resource: NativeIdentity) -> MemoryQueue {
    MemoryQueue { is_concluded: is_concluded(&resource), identity: resource }
}

#[cfg(test)]
mod tests;
