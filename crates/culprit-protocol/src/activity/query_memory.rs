//! The memory that a server sets aside for a query before it runs, such as for its sorts. A query that finds too little of
//! it left waits in a queue.
use culprit_model::{Counter, NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What one query of a request has. It has none of it while it waits.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryMemory {
    /// `None` if nothing that the server says shows which one it is.
    pub queue: Option<MemoryQueue>,
    pub reserved_bytes: Counter,
}

/// Only requests in the same queue compete for memory.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MemoryQueue {
    pub identity: NativeIdentity,
    /// The server didn't name it. It follows from something else that the server says of the request, so it's likely and
    /// not proven.
    pub is_concluded: bool,
}

impl QueryMemory {
    pub fn waits(&self) -> bool {
        self.reserved_bytes.get() == 0
    }

    /// What these queries have together, in whatever queue.
    pub fn of_all<'q>(queries: impl IntoIterator<Item = &'q Self>) -> Counter {
        Counter::new(queries.into_iter().map(|query| query.reserved_bytes.get()).fold(0, u64::saturating_add))
    }

    /// What a request has of the memory of this queue.
    pub fn reserved_in(queries: &[Self], queue: &NativeIdentity) -> Counter {
        Self::of_all(queries.iter().filter(|query| query.is_in(queue)))
    }

    /// Whether it is only likely that the request has memory of this queue, or waits for some.
    pub fn is_concluded_in(queries: &[Self], queue: &NativeIdentity) -> bool {
        let of_queue = |query: &&Self| query.is_in(queue);
        queries.iter().filter(of_queue).any(|query| query.queue.as_ref().is_some_and(|queue| queue.is_concluded))
    }

    pub fn is_in(&self, queue: &NativeIdentity) -> bool {
        self.queue_identity() == Some(queue)
    }

    pub fn queue_identity(&self) -> Option<&NativeIdentity> {
        Some(&self.queue.as_ref()?.identity)
    }

    /// Whether nobody knows with whom the request competed for some of its memory.
    pub fn has_some_of_an_unknown_queue(queries: &[Self]) -> bool {
        queries.iter().any(|query| query.queue.is_none() && !query.waits())
    }

    /// The queue in which a request waits.
    pub fn awaited_queue(queries: &[Self]) -> Option<&NativeIdentity> {
        queries.iter().find(|query| query.waits())?.queue_identity()
    }

    pub fn is_valid(&self) -> bool {
        self.queue_identity().is_none_or(NativeIdentity::is_valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(queue: Option<&str>, bytes: u64) -> QueryMemory {
        let named = |id| MemoryQueue { identity: NativeIdentity::new(id), is_concluded: false };
        QueryMemory { queue: queue.map(named), reserved_bytes: Counter::new(bytes) }
    }

    #[test]
    fn a_queue_that_the_server_did_not_name_stays_marked() {
        let concluded = MemoryQueue { identity: NativeIdentity::new("large"), is_concluded: true };
        let queries =
            [query(Some("small"), 8), QueryMemory { queue: Some(concluded), reserved_bytes: Counter::new(30) }];
        let is_concluded = |id| QueryMemory::is_concluded_in(&queries, &NativeIdentity::new(id));
        assert!(is_concluded("large") && !is_concluded("small"));
        assert_eq!(QueryMemory::reserved_in(&queries, &NativeIdentity::new("large")).get(), 30);
    }

    /// A query can run another one, and both ask for their own memory.
    #[test]
    fn a_request_can_have_memory_and_wait_for_more() {
        let queries = [query(Some("large"), 30), query(Some("large"), 12), query(None, 8), query(Some("small"), 0)];
        assert_eq!(QueryMemory::of_all(&queries).get(), 50);
        assert!(QueryMemory::has_some_of_an_unknown_queue(&queries));
        assert!(!QueryMemory::has_some_of_an_unknown_queue(&[query(None, 0), query(Some("large"), 30)]));
        let reserved = |queue| QueryMemory::reserved_in(&queries, &NativeIdentity::new(queue)).get();
        assert_eq!([reserved("large"), reserved("small"), reserved("other")], [42, 0, 0]);
        assert_eq!(QueryMemory::awaited_queue(&queries), Some(&NativeIdentity::new("small")));
        assert_eq!(QueryMemory::awaited_queue(&queries[..3]), None, "nothing of it waits");
        assert_eq!(QueryMemory::awaited_queue(&[query(None, 0)]), None, "the server didn't say where it waits");
    }
}
