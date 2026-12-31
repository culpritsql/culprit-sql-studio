//! In which queue each request of a poll had memory for its queries, or waited for some.
//!
//! The first statement of a poll shows at one moment how much of it each request had and who waited. It can't say in which
//! queue: each resource pool has two of them, one only for small queries, and only requests in the same queue compete. So
//! if somebody that the poll shows waits for memory, one more question asks for the queues. It is the last one of a poll
//! and needs no workspace memory itself. If the server refuses it, takes too long or hides the pools, the workload groups in
//! the first statement still show who likely competes.
use super::{
    roster::{RequestNumber, SessionNumber},
    text_list,
};
use crate::{
    activity::{reads::held::ActivityRecord, session_context::MssqlRequestExecution},
    request_work::memory::queue::{QueuePlace, Queues, memory_queue},
    rights,
    row::NativeRow,
    session::missing_reason,
    sql_time::native_time,
};
use culprit_model::{
    Counter, Error, NativeIdentity, Result,
    coverage::{QueryMemoryGap, UnlistedQueryMemory, UnlistedReservations, UnreadAnswer},
    error::SourceRefusal,
};
use culprit_protocol::{
    CollectionStop,
    activity::{ActivityWaitClass, QueryMemory},
};
use std::collections::{BTreeMap, BTreeSet};

/// With so many entries the list stays below 350 KB. If it is longer, no queue is known, because somebody could be missing.
const MOST_ENTRIES: usize = 5_000;
const GRANTS: &str = "memory_grants";
/// SQL Server counts the memory of a request in pages of 8 KB, and that of its queries in KB.
const PAGE_BYTES: u64 = 8_192;
const KIBIBYTE: u64 = 1_024;

pub fn query() -> String {
    let grants = text_list::select(
        MOST_ENTRIES + 1,
        &[
            "g.session_id",
            "g.request_id",
            "g.pool_id",
            "g.resource_semaphore_id",
            "ISNULL(g.granted_memory_kb,0)",
            "CONVERT(varchar(40),CAST(g.request_time AS datetime2),126)",
        ],
        "FROM sys.dm_exec_query_memory_grants g WHERE g.session_id<>@@SPID",
    );
    format!("SELECT /* culprit */ {grants} AS {GRANTS} OPTION(MAXDOP 1)")
}

/// What the first statement says of one request. It names no queue.
pub fn of_request(reserved_pages: Option<u64>, waits: bool) -> Option<Vec<QueryMemory>> {
    let without_queue = |bytes| QueryMemory { queue: None, reserved_bytes: Counter::new(bytes) };
    let bytes = reserved_pages?.saturating_mul(PAGE_BYTES);
    let reserved = (bytes > 0).then(|| without_queue(bytes));
    Some(reserved.into_iter().chain(waits.then(|| without_queue(0))).collect())
}

/// One request that had memory at the moment of the poll, or waited for some.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    started: String,
    queries: Vec<Query>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Query {
    place: QueuePlace,
    reserved_bytes: Counter,
}

impl Reservation {
    /// What the first statement says of a request in this workload group.
    pub fn of_request(started: &str, group: Option<&String>, queries: &[QueryMemory]) -> Self {
        let queries = queries.iter().map(|memory| Query {
            place: QueuePlace::of_request(group.cloned(), memory.waits(), memory.reserved_bytes),
            reserved_bytes: memory.reserved_bytes,
        });
        Self { started: started.into(), queries: queries.collect() }
    }

    fn take(&mut self, own: &[&Grant]) {
        let Some(seen) = self.queries.first().map(|query| query.place.clone()) else { return };
        let answered = |grant: &Grant| seen.answered(grant.pool.clone(), grant.semaphore.clone());
        let is_one_queue = own.windows(2).all(|pair| answered(pair[0]) == answered(pair[1]));
        match own {
            [] => {}
            // The amounts stay those of the one moment that shows everybody.
            [grant, ..] if is_one_queue => {
                self.queries.iter_mut().for_each(|query| query.place = answered(grant));
            }
            _ => {
                let query = |grant: &&Grant| Query { place: answered(grant), reserved_bytes: grant.reserved_bytes };
                self.queries = own.iter().map(query).collect();
            }
        }
    }
}

/// Everybody on the server who had memory or waited for some, also those whom the poll doesn't show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reservations {
    at: String,
    by_request: BTreeMap<RequestNumber, Reservation>,
    /// The poll's own list of requests reached its limit.
    has_more: bool,
}

impl Reservations {
    pub fn at(at: &str, requests: impl IntoIterator<Item = (RequestNumber, Reservation)>, has_more: bool) -> Self {
        let having = requests.into_iter().filter(|(_, reservation)| !reservation.queries.is_empty());
        Self { at: at.into(), by_request: having.collect(), has_more }
    }

    /// Takes what the answer says of each query. A query that asked for memory only later isn't one of those that the poll
    /// saw. The answer is newer than the poll, so it has no query of an earlier request with the same number. A query can
    /// seem to have asked a moment before its request began.
    fn take(&mut self, grants: &[Grant]) {
        for (number, seen) in &mut self.by_request {
            let is_its_own = |grant: &&Grant| grant.request == *number && grant.asked_at <= self.at;
            let own: Vec<_> = grants.iter().filter(is_its_own).collect();
            seen.take(&own);
        }
    }

    fn in_queues(self) -> InQueues {
        let everybody = self.by_request.values().flat_map(|seen| &seen.queries);
        let queues = Queues::of(everybody.map(|query| (&query.place, query.reserved_bytes.get() == 0)));
        let memory = |query: &Query| QueryMemory {
            queue: queues.resource(&query.place).map(memory_queue),
            reserved_bytes: query.reserved_bytes,
        };
        let by_request = self.by_request.iter().map(|(number, seen)| {
            let started = seen.started.clone();
            (*number, (started, seen.queries.iter().map(memory).collect()))
        });
        InQueues { by_request: by_request.collect(), has_more: self.has_more, has_queues: queues != Queues::Unknown }
    }
}

/// The same requests with the queues, as far as anybody knows them.
struct InQueues {
    /// Each with its start.
    by_request: BTreeMap<RequestNumber, (String, Vec<QueryMemory>)>,
    has_more: bool,
    has_queues: bool,
}

impl InQueues {
    fn give_to(&self, shown: &mut [ActivityRecord]) {
        for record in shown {
            let seen = number_of(record).and_then(|number| self.by_request.get(&number));
            let started = record.facts.key.request.as_ref().map(|request| request.generation.as_str());
            let Some((_, queries)) = seen.filter(|(own, _)| started == Some(own)) else { continue };
            if let Some(memory) = execution(record).and_then(|request| request.query_memory.as_mut()) {
                memory.clone_from(queries);
            }
        }
    }

    /// Those with memory in a queue in which somebody shown waits, and who have no row of their own. There can be more of
    /// them if somebody gave the memory back before the server could say from which queue it was.
    fn unlisted(&self, shown: &[ActivityRecord], others_are_hidden: bool) -> UnlistedQueryMemory {
        let listed: BTreeSet<_> = shown.iter().filter_map(number_of).collect();
        let waiting = listed.iter().filter_map(|number| self.by_request.get(number));
        let awaited: BTreeSet<_> = waiting.filter_map(|(_, queries)| QueryMemory::awaited_queue(queries)).collect();
        let others = || self.by_request.iter().filter(|(number, _)| !listed.contains(number));
        let unlisted = |queue: &NativeIdentity| {
            let reserved = others().map(|(_, (_, queries))| QueryMemory::reserved_in(queries, queue));
            UnlistedReservations::of(queue, reserved.filter(|reserved| reserved.get() > 0))
        };
        let counted = awaited.into_iter().filter_map(unlisted).collect();
        let has_unnamed =
            self.by_request.values().any(|(_, queries)| QueryMemory::has_some_of_an_unknown_queue(queries));
        UnlistedQueryMemory { counted, at_least: self.has_more || has_unnamed, others_are_hidden, unread_queues: None }
    }
}

/// Whether somebody that the poll shows waits for memory. Only then it matters who has it.
pub fn is_awaited(shown: &[ActivityRecord]) -> bool {
    let waits = |record: &ActivityRecord| record.facts.request_wait().and_then(|wait| wait.class);
    shown.iter().any(|record| waits(record) == Some(ActivityWaitClass::ExecutionGrant))
}

/// Puts the queues into the rows of the poll, and says what it can't tell about them. Only an error that ends the whole
/// read comes back as one.
///
/// Azure SQL Database shows a login only the requests of its own database, and in an elastic pool others share the memory.
/// If it refuses the list, no right on the database is known to bring it, so the answer names none.
pub fn give_queues(
    shown: &mut [ActivityRecord],
    mut seen: Reservations,
    answer: Result<Vec<NativeRow>>,
    of_azure_database: bool,
) -> Result<Option<QueryMemoryGap>> {
    let grants = match answer {
        Ok(rows) => rows.first().ok_or(UnreadAnswer::Stopped(CollectionStop::InvalidPage)).and_then(Grant::read),
        Err(error) => Err(why_unread(error, of_azure_database)?),
    };
    let unread_queues = match grants {
        Ok(grants) => {
            seen.take(&grants);
            None
        }
        Err(why) => Some(why),
    };
    let seen = seen.in_queues();
    seen.give_to(shown);
    let unlisted = seen.unlisted(shown, of_azure_database);
    Ok(match unread_queues {
        Some(why) if !seen.has_queues => Some(QueryMemoryGap::Unread(why)),
        // The workload groups don't show everybody who had some.
        Some(why) => UnlistedQueryMemory { at_least: true, unread_queues: Some(why), ..unlisted }.gap(),
        None => unlisted.gap(),
    })
}

/// The poll has its whole answer by now. So a limit that ends a read ends only this question.
fn why_unread(error: Error, of_azure_database: bool) -> Result<UnreadAnswer> {
    use CollectionStop::{ByteLimit, PageLimit, Pressure, PressureUnavailable, QueryLimit};
    let stopped = CollectionStop::from_error(&error);
    if matches!(stopped, ByteLimit | PageLimit | Pressure | PressureUnavailable | QueryLimit) {
        return Ok(UnreadAnswer::Stopped(stopped));
    }
    let lacks_a_right = missing_reason(error)?.lacks_a_right();
    Ok(if lacks_a_right && !of_azure_database {
        UnreadAnswer::Refused(Box::new(SourceRefusal::missing_right(rights::INSTANCE_STATE.named)))
    } else {
        UnreadAnswer::Stopped(stopped)
    })
}

/// One query that has memory or waits for some.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Grant {
    request: RequestNumber,
    asked_at: String,
    pool: Option<String>,
    semaphore: Option<String>,
    reserved_bytes: Counter,
}

impl Grant {
    fn read(answer: &NativeRow) -> Result<Vec<Self>, UnreadAnswer> {
        let damaged = UnreadAnswer::Stopped(CollectionStop::InvalidPage);
        let entries = text_list::text(answer, GRANTS).and_then(text_list::entries::<6>).ok_or(damaged.clone())?;
        if entries.len() > MOST_ENTRIES {
            return Err(UnreadAnswer::Stopped(CollectionStop::RowLimit));
        }
        entries.into_iter().map(Self::of).collect::<Option<_>>().ok_or(damaged)
    }

    fn of([session, request, pool, semaphore, kibibytes, asked_at]: [&str; 6]) -> Option<Self> {
        // Azure SQL Database hides the pool.
        let id = |id: &str| (!id.is_empty()).then(|| id.to_owned());
        Some(Self {
            request: (session.parse().ok()?, request.parse().ok()?),
            asked_at: native_time(asked_at).ok()?,
            pool: id(pool),
            semaphore: id(semaphore),
            reserved_bytes: Counter::new(kibibytes.parse::<u64>().ok()?.saturating_mul(KIBIBYTE)),
        })
    }
}

fn number_of(record: &ActivityRecord) -> Option<RequestNumber> {
    let key = &record.facts.key;
    Some((key.session.id.parse::<SessionNumber>().ok()?, key.request.as_ref()?.id.parse().ok()?))
}

fn execution(record: &mut ActivityRecord) -> Option<&mut MssqlRequestExecution> {
    record.facts.session_context.as_mut()?.native.as_mut()?.request.as_mut()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture {
    use super::{GRANTS, query};
    use crate::row::{NativeRow, Val};

    pub fn answer(entries: &str) -> NativeRow {
        NativeRow::of(&[(GRANTS, Val::Text(entries.into()))])
    }

    /// What a server says that has given nobody any memory. `None` if this isn't the question.
    pub fn nobody(sql: &str) -> Option<Vec<NativeRow>> {
        (sql == query()).then(|| vec![answer("")])
    }
}

#[cfg(test)]
mod tests;
