//! The kinds of incidents that a read of ClickHouse opens, each with a server that has its trouble. A test of the whole
//! collector causes them all.
use crate::{CaptureSelection, CapturedFact, ClickHouseProvider};
use culprit_clickhouse_knowledge::{
    evidence::ClickHousePressureEvent,
    reads::{EXAMPLE_TIME, SavedRead},
};
use culprit_model::{Result, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionSubject, connection::ConnectionSpec};
use culprit_read::scripted_trouble::{
    Clock, Dialled, Has, Moment, Running, ServerTime, Starting, Trouble, UnknownStatements,
};
use minutes::Shortage;
use node::{LongQuery, Look, Wrong};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tables::OfTables;
use tokio::{net::TcpListener, task::JoinHandle};

#[cfg(test)]
pub(crate) mod asked;
mod http;
mod minutes;
mod node;
mod tables;

const MINUTE: Duration = Duration::from_secs(60);
/// What a statement did in an hour is compared with the three hours before, and three quiet ones end it. The first and the
/// last of them have to be read in full.
const ONE_OF_SEVEN_HOURS: [Duration; 3] =
    [Duration::from_secs(3 * 3_600 + 600), Duration::from_secs(3_600), Duration::from_secs(3 * 3_600 + 600)];
const OPERATIONAL: &str = "clickhouse.operational";
/// The log of queries says it in its own row of the run.
const ONE_RUN: &str = "clickhouse.recorded-execution";

/// What the page says for a query that ended with an error.
const FAILED: &str =
    "The error names the query that failed. Whether other work on the node used what it lacked isn't confirmed.";
const INSERTS: &str = "The table is known. Which inserts made so many parts isn't confirmed.";
const NETWORK: &str = "A server couldn't reach another one or Keeper. No query of this database does that.";
/// What it says for a query that waited.
const WAITED: &str = "ClickHouse says how long the query waited. It doesn't say which other query had what it needed.";
/// The log of views has the first two, and the one of queries says who ran the insert. Its database has the name of the
/// test's connection.
const VIEW: [&str; 5] = ["Maintenance is responsible: ", ".orders_by_day. It concerned ", HAD_IT, QUERY, BY];
/// A query that did too much itself, and one that only had the trouble.
const DID_IT: &str = "This statement is responsible for this work, which the server measured.";
const HAD_IT: &str = "This statement waited, failed or was slow.";
const QUERY: &str = "SQL excerpt: SELECT customer_id, sum(total) FROM orders GROUP BY customer_id";
/// Who ran the query for which the incident opened, as the log of queries says.
const BY: &str = "application checkout; user shop; host 10.0.0.7";

/// The kind, the number and the name of its error, whether one failure is enough, the title, and who is responsible.
type Failure = (&'static str, u32, &'static str, bool, &'static str, &'static [&'static str]);
/// <https://clickhouse.com/docs/operations/system-tables/errors>
pub(crate) const FAILURES: &[Failure] = &[
    (
        "MemoryLimit",
        241,
        "MEMORY_LIMIT_EXCEEDED",
        false,
        "Query exceeded its memory limit",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    (
        "PartsLimit",
        252,
        "TOO_MANY_PARTS",
        false,
        "ClickHouse rejected an insert because of part count",
        &[INSERTS, HAD_IT, QUERY, BY],
    ),
    (
        "ConcurrencyLimit",
        202,
        "TOO_MANY_SIMULTANEOUS_QUERIES",
        false,
        "ClickHouse refused concurrent work",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    (
        "TaskSchedulingFailure",
        439,
        "CANNOT_SCHEDULE_TASK",
        false,
        "ClickHouse could not schedule a task for this request",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    (
        "DeadlockAvoided",
        473,
        "DEADLOCK_AVOIDED",
        false,
        "ClickHouse stopped a request to avoid a deadlock",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    ("Timeout", 159, "TIMEOUT_EXCEEDED", false, "A query reached its execution deadline", &[FAILED, HAD_IT, QUERY, BY]),
    (
        "DiskSpace",
        243,
        "NOT_ENOUGH_SPACE",
        true,
        "ClickHouse could not reserve disk space",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    (
        "Keeper",
        999,
        "KEEPER_EXCEPTION",
        false,
        "ClickHouse reported a coordination failure",
        &[NETWORK, HAD_IT, QUERY, BY],
    ),
    ("RejectedQuery", 60, "UNKNOWN_TABLE", false, "ClickHouse recorded a failed query", &[FAILED, HAD_IT, QUERY, BY]),
    ("QueryLimit", 158, "TOO_MANY_ROWS", false, "A query exceeded a configured limit", &[FAILED, HAD_IT, QUERY, BY]),
    (
        "ReplicaUnavailable",
        369,
        "ALL_REPLICAS_ARE_STALE",
        false,
        "ClickHouse could not select enough eligible replicas",
        &[NETWORK, HAD_IT, QUERY, BY],
    ),
    (
        "NetworkFailure",
        279,
        "ALL_CONNECTION_TRIES_FAILED",
        false,
        "A query encountered a network failure",
        &[NETWORK, HAD_IT, QUERY, BY],
    ),
    (
        "ReadOnlyWrite",
        242,
        "TABLE_IS_READ_ONLY",
        false,
        "ClickHouse refused a write as read-only",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
];

/// The kind, the counter of the query that shows it, the title, and who is responsible.
type SlowRun = (&'static str, ClickHousePressureEvent, &'static str, &'static [&'static str]);
/// <https://clickhouse.com/docs/operations/system-tables/events>
const SLOW_RUNS: &[SlowRun] = {
    use ClickHousePressureEvent::*;
    &[
        (
            "ExternalSort",
            ExternalSortCompressedBytes,
            "A slow query wrote sort data to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "ExternalAggregation",
            ExternalAggregationCompressedBytes,
            "A slow query wrote aggregation data to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "ExternalJoin",
            ExternalJoinCompressedBytes,
            "A slow query wrote join data to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "ExternalDistinct",
            ExternalDistinctCompressedBytes,
            "A slow query wrote DISTINCT keys to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "ExternalSet",
            ExternalSetCompressedBytes,
            "A slow query wrote an IN set to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "PackedPartWriterSpill",
            ExternalPackedPartWriterCompressedBytes,
            "A slow query wrote buffered part data to temporary storage",
            &[DID_IT, QUERY, BY],
        ),
        (
            "MemoryOvercommitWait",
            MemoryOvercommitWaitTimeMicroseconds,
            "A slow query waited for memory to be released",
            &[WAITED, HAD_IT, QUERY, BY],
        ),
        (
            "WorkerQueueWait",
            GlobalThreadPoolJobWaitTimeMicroseconds,
            "A slow query accumulated worker queue time",
            &[WAITED, HAD_IT, QUERY, BY],
        ),
        (
            "CpuSlotWait",
            ConcurrencyControlWaitMicroseconds,
            "A slow query waited for CPU scheduling slots",
            &[WAITED, HAD_IT, QUERY, BY],
        ),
        (
            "ThreadPoolLockWait",
            GlobalThreadPoolLockWaitMicroseconds,
            "A slow query waited on internal thread-pool locks",
            &[WAITED, HAD_IT, QUERY, BY],
        ),
        (
            "ReadWriteLockWait",
            RWLockReadersWaitMilliseconds,
            "A slow query accumulated internal read/write lock waits",
            &[WAITED, HAD_IT, QUERY, BY],
        ),
    ]
};

type Of<What> = (&'static str, What, &'static str, &'static [&'static str]);

const SHORTAGES: &[Of<Shortage>] = &[
    (
        "SustainedCpu",
        Shortage::Cpu,
        "Sustained CPU use on the shared ClickHouse node",
        &["A limit of the service is responsible: CGroupMaxCPU.", "90% of it was in use."],
    ),
    (
        "LowMemoryHeadroom",
        Shortage::Memory,
        "Low memory headroom on the shared ClickHouse node",
        &["A limit of the service is responsible: CGroupMemoryTotal.", "95% of it was in use."],
    ),
    (
        "GrowingMergeQueue",
        Shortage::Merges,
        "The replicated merge queue is growing",
        &[DID_IT, "SQL excerpt: INSERT INTO orders", BY, "made 75% of all parts"],
    ),
    (
        "GlobalWorkerQueueDelay",
        Shortage::Workers,
        "Jobs waited in the node\u{2019}s global worker queue",
        &[DID_IT, QUERY, BY, "had 50% of the time of all threads"],
    ),
];

const OF_TABLES: &[Of<OfTables>] = &[
    (
        "MutationFailure",
        OfTables::MutationFails,
        "An unfinished mutation recorded a failed part",
        &["Maintenance is responsible: mutation_", "The server itself names it as the reason."],
    ),
    (
        "ReplicationRetry",
        OfTables::ReplicaRetries,
        "A replication task recorded an exception",
        &["Maintenance is responsible: queue-0000000042", "The task comes from replica node-2."],
    ),
    ("ReplicaReadOnly", OfTables::ReplicaIsReadOnly, "A replica reported read-only state", &[NETWORK]),
    ("ReplicaSessionExpired", OfTables::ReplicaLostItsSession, "A replica lost its Keeper session", &[NETWORK]),
    (
        "ReplicaDelay",
        OfTables::ReplicaIsLate,
        "A replica reported at least five minutes of delay",
        &[
            "The oldest one comes from this replica itself.",
            DID_IT,
            "SQL excerpt: INSERT INTO orders",
            BY,
            "counted before compression.",
        ],
    ),
    (
        "DistributedSendBlocked",
        OfTables::SendingIsBlocked,
        "A distributed insert queue is blocked",
        &[
            "The server's log shows that it asked for exactly this, and that nothing has taken it back since.",
            "SQL excerpt: SYSTEM STOP DISTRIBUTED SENDS orders_everywhere",
            BY,
        ],
    ),
];

/// Another log than the one of queries shows them, and names the run.
const OF_A_RUN: &[Of<OfTables>] = &[
    (
        "DistributedQueryRegression",
        OfTables::QueryGotSlower,
        "A distributed query family took longer on the coordinator",
        &[DID_IT, QUERY, BY],
    ),
    ("AsyncInsertFailure", OfTables::InsertsFailLater, "An asynchronous insert failed", &[FAILED, HAD_IT, QUERY, BY]),
    (
        "MaterializedViewFailure",
        OfTables::ViewFails,
        "A materialized view failed during an insert",
        &[FAILED, HAD_IT, QUERY, BY],
    ),
    (
        "SlowMaterializedView",
        OfTables::ViewIsSlow,
        "A materialized view took at least one second to process an insert",
        &VIEW,
    ),
];

pub fn troubles() -> Vec<Trouble> {
    let failed = FAILURES.iter().map(|&(kind, code, name, is_enough, title, who)| Trouble {
        title,
        who,
        asks: &[ONE_RUN],
        ..trouble(kind, OPERATIONAL, Wrong::Fails { code, name, is_enough })
    });
    let slow = SLOW_RUNS.iter().map(|&(kind, event, title, who)| Trouble {
        title,
        who,
        asks: &[ONE_RUN],
        ..trouble(kind, OPERATIONAL, Wrong::Slow(event))
    });
    let of_the_node = SHORTAGES.iter().map(|&(kind, shortage, title, who)| Trouble {
        title,
        who,
        subject: CollectionSubject::Shared { resource: node::resource() },
        ..trouble(kind, "clickhouse.node-health", Wrong::Short(shortage))
    });
    let of_tables = OF_TABLES.iter().map(|&(kind, wrong, title, who)| Trouble {
        title,
        who,
        ..trouble(kind, OPERATIONAL, Wrong::Tables(wrong))
    });
    let of_a_run = OF_A_RUN.iter().map(|&(kind, wrong, title, who)| Trouble {
        title,
        who,
        asks: &[ONE_RUN],
        ..trouble(kind, OPERATIONAL, Wrong::Tables(wrong))
    });
    let busy = Trouble {
        title: "One statement had ",
        who: &[DID_IT, QUERY],
        stages: ONE_OF_SEVEN_HOURS,
        ..trouble("HeavyStatement", OPERATIONAL, Wrong::Busy)
    };
    let running = long_requests(&TWO_LONG_QUERIES[..1]);
    failed.chain(slow).chain(of_the_node).chain(of_tables).chain(of_a_run).chain([busy, running]).collect()
}

fn long_requests(queries: &'static [LongQuery]) -> Trouble {
    Trouble {
        title: "Long-running request observation",
        who: &["Session shop"],
        // The process list has its text, and no read asks for it yet.
        left_out: Some(node::SQL),
        asks: &["clickhouse.current-request-work"],
        // It can come back within an hour.
        stages: [6 * MINUTE, 6 * MINUTE, 66 * MINUTE],
        ..trouble("LongRequest", "clickhouse.activity", Wrong::Running(queries))
    }
}

/// The IDs of the two queries of [`two_long_requests`]. The first ends with the trouble, and the second one goes on.
pub const ENDS_AND_GOES_ON: [&str; 2] = [TWO_LONG_QUERIES[0].id, TWO_LONG_QUERIES[1].id];
const TWO_LONG_QUERIES: &[LongQuery] = &[
    LongQuery { id: "3f1d2a7e-52c4-4b1e-9f0a-51e0c7a9d204", later: Duration::ZERO, ends_with_the_trouble: true },
    LongQuery { id: "b86c0d19-7a35-4f6e-8d2b-c47f13e590aa", later: MINUTE, ends_with_the_trouble: false },
];

/// An application has one user for all its queries, and two of them run for long at the same time.
pub fn two_long_requests() -> Trouble {
    long_requests(TWO_LONG_QUERIES)
}

/// A server without a trouble, at the time that the examples of the reads are from.
pub async fn without_trouble(read: &'static SavedRead, has: Has) -> Running {
    let wrong = match has {
        Has::ItsExample => Wrong::Example(read),
        Has::NoRow => Wrong::Running(&[]),
        Has::NoRight => Wrong::Denied(read),
    };
    let now: ServerTime = EXAMPLE_TIME.parse().unwrap();
    start_at(wrong, Arc::new(move || Moment { now, lasts_from: now, over_from: now + 60 * MINUTE })).await
}

/// What the capture of a database has from this read as soon as it's approved.
pub async fn once_approved(
    spec: &ConnectionSpec,
    read: &'static SavedRead,
) -> Result<(Vec<CapturedFact>, Vec<StateSourceCoverage>)> {
    let provider = ClickHouseProvider::new(spec)?;
    let mut reader =
        provider.capture_reader(CaptureSelection::Operational(None), &CollectionBudget::default(), None)?;
    reader.once_approved(read).await
}

/// A start that two polls could once take for two, so the same trouble opened a second incident. Each poll took the
/// next half minute after the start of the server for its name, and the next quarter of a minute after that of a
/// request. But it knew both only to a second. Later it kept two seconds to that mark, and then the same happened two
/// seconds before. Half a second before the mark, half of all polls see the start before it and the others after it. If
/// it's only one poll now and then, none of them opens an incident in the few minutes of a test.
pub struct BesideAMark {
    /// How long before a half minute the server starts.
    server: Duration,
    /// It begins `later` after a quarter of a minute of the server's time.
    request: &'static [LongQuery],
}

impl BesideAMark {
    pub const SERVER: Self = Self::of_the_server(500);
    pub const SERVER_TWO_SECONDS_EARLIER: Self = Self::of_the_server(2_500);
    pub const REQUEST: Self = Self::of_the_request(&[Self::began(14_500)]);
    pub const REQUEST_TWO_SECONDS_EARLIER: Self = Self::of_the_request(&[Self::began(12_500)]);

    const fn of_the_server(ms: u64) -> Self {
        Self { server: Duration::from_millis(ms), request: &const { [Self::began(5_000)] } }
    }
    const fn of_the_request(request: &'static [LongQuery]) -> Self {
        Self { server: Duration::from_secs(10), request }
    }
    const fn began(ms: u64) -> LongQuery {
        LongQuery { later: Duration::from_millis(ms), ..TWO_LONG_QUERIES[0] }
    }
}

pub fn long_request_beside_a_mark(start: BesideAMark) -> Trouble {
    let wrong = Wrong::Running(start.request);
    let played = move |clock| Box::pin(start_at(wrong, at_any_part_of_a_second(clock, start.server))) as Starting;
    Trouble { start: Box::new(played), ..long_requests(start.request) }
}

/// A poll comes at another tenth of a second than the one before it. The clock of a test is always at the same one.
fn at_any_part_of_a_second(clock: Clock, server: Duration) -> Clock {
    Arc::new(move || {
        let at = clock();
        let [now, lasts_from] = [at.now, at.lasts_from].map(|time| time.timestamp());
        let second = |seconds| ServerTime::from_timestamp(seconds, 0).unwrap();
        let tenth = (now.div_euclid(10) * 7).rem_euclid(10) as u64;
        let now = second(now) + Duration::from_millis(100 * tenth);
        Moment { now, lasts_from: second(lasts_from.div_euclid(30) * 30) - server, ..at }
    })
}

fn trouble(kind: &'static str, shown_by: &'static str, wrong: Wrong) -> Trouble {
    Trouble {
        product: culprit_clickhouse_portable::PRIMARY_PRODUCT.id,
        kind,
        shown_by,
        subject: CollectionSubject::Database,
        options: vec![("sslmode", "disable".into())],
        title: "",
        who: &[],
        left_out: None,
        asks: &[],
        log: None,
        // Each report has the last quarter of an hour of a log, so that much longer it still shows the trouble.
        stages: [20 * MINUTE, 20 * MINUTE, 45 * MINUTE],
        start: Box::new(move |clock| Box::pin(start_at(wrong, clock))),
    }
}

async fn start_at(wrong: Wrong, clock: Clock) -> Running {
    let (unknown, answered, limits) = (UnknownStatements::default(), Answered::default(), Limits::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(Served {
        wrong,
        clock,
        unknown: unknown.clone(),
        answered: answered.clone(),
        limits: limits.clone(),
        last: Mutex::default(),
    });
    let accepts = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let served = Arc::clone(&served);
            tokio::spawn(async move {
                // The client can leave at any time.
                drop(http::serve(socket, |statement| served.answer(statement)).await);
            });
        }
    });
    let server = Scripted {
        accepts,
        #[cfg(test)]
        answered,
        #[cfg(test)]
        limits,
    };
    Running { port, dialled: Dialled::ByItself, unknown, server: Box::new(server) }
}

/// Each statement, with the values that it had the last time, and its answer to them.
type Answers = BTreeMap<String, (BTreeMap<String, String>, Vec<Value>)>;
type Answered = Arc<Mutex<Answers>>;
/// The rows and the bytes that each statement may read, as the client has sent them.
type Limits = Arc<Mutex<BTreeMap<String, [String; 2]>>>;

/// A server that has a trouble.
struct Scripted {
    accepts: JoinHandle<()>,
    #[cfg(test)]
    answered: Answered,
    #[cfg(test)]
    limits: Limits,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.accepts.abort();
    }
}

struct Served {
    wrong: Wrong,
    clock: Clock,
    unknown: UnknownStatements,
    answered: Answered,
    limits: Limits,
    last: Mutex<ServerTime>,
}

impl Served {
    fn answer(&self, asked: &http::Statement) -> Result<Vec<Value>, u32> {
        let look = Look { wrong: self.wrong, asked, at: self.now() };
        let rows = node::answer(&look).inspect_err(|&code| {
            if code == http::SYNTAX_ERROR {
                self.unknown.note(&asked.sql);
            }
        })?;
        let limits = ["max_rows_to_read", "max_bytes_to_read"].map(|name| asked.setting(name).to_owned());
        self.limits.lock().unwrap().insert(asked.sql.clone(), limits);
        self.answered.lock().unwrap().insert(asked.sql.clone(), (asked.values(), rows.clone()));
        Ok(rows)
    }

    /// The clock of a test stands still during a read, but a server needs a moment for each statement.
    fn now(&self) -> Moment {
        let mut last = self.last.lock().unwrap();
        let clock = (self.clock)();
        *last = clock.now.max(*last + Duration::from_millis(1));
        Moment { now: *last, ..clock }
    }
}
