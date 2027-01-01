//! The kinds of incidents that a read of MySQL or MariaDB opens, each with a server that has its trouble. A test of the whole
//! collector causes them all.
use crate::{
    read::AUTOCOMMIT,
    scripted_wire::{self, Wire},
};
use culprit_model::{SharedResourceIdentity, products::ProductDescriptor};
use culprit_mysql_knowledge::{
    instance,
    probe::probe_sql,
    reads::{
        Recording,
        session::Rec,
        testing::server::{ITS_READER, Moment, Server, Troubles},
    },
};
use culprit_mysql_portable::{MARIADB_PRODUCT, PRIMARY_PRODUCT};
use culprit_protocol::CollectionSubject;
use culprit_read::scripted_trouble::{self, Clock, Dialled, Has, Running, ServerTime, Trouble, UnknownStatements};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{net::TcpListener, task::JoinHandle};

mod asked;
pub use asked::asks_of_release;

/// The newest release of each product that the reads have numbers for. The others differ in statements and answers, not in
/// the way through the collector, and a test of the reads goes through all of them.
const MYSQL: &str = "8.4.13";
const MARIADB: &str = "11.8.9-MariaDB-ubu2404";
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// What a statement did in an hour is compared with the three hours before, and three quiet ones end it. The first and the
/// last of them have to be read in full.
const ONE_OF_SEVEN_HOURS: [Duration; 3] =
    [Duration::from_secs(3 * 3_600 + 600), HOUR, Duration::from_secs(3 * 3_600 + 600)];
/// How long a server has run when its trouble begins. That's longer than any time before a trouble, so that it already runs
/// when the collector starts.
const UP_BEFORE: u64 = 4 * 3_600;
const SYNTAX_ERROR: u16 = 1064;
const ACCESS_DENIED: u16 = 1142;

pub fn troubles() -> Vec<Trouble> {
    let of_the_statements = [PRIMARY_PRODUCT, MARIADB_PRODUCT].iter().flat_map(of_the_statements);
    of_the_statements.chain(of_the_server()).collect()
}

/// What the counters of the statements open. Each product has its own list of them.
fn of_the_statements(product: &ProductDescriptor) -> [Trouble; 3] {
    [
        Trouble {
            title: "Query digest 123456789abcdef0123456789abcdef0 recorded 40 ms per call, up from 1 ms",
            who: &[
                "This statement is responsible for this work, which the server measured.",
                "SELECT `name` FROM `orders` WHERE `id` = ?",
            ],
            ..trouble("MysqlDigestRegression", "mysql.statement-counters", product)
        },
        Trouble {
            title: "One statement had ",
            who: &[
                "This statement is responsible for this work, which the server measured.",
                "The query history has it as query 23456789abcdef0123456789abcdef01.\n  \
                 SQL excerpt: UPDATE `orders` SET `state` = ? WHERE `id` = ?",
            ],
            stages: ONE_OF_SEVEN_HOURS,
            ..trouble("HeavyStatement", "mysql.statement-counters", product)
        },
        Trouble {
            title: "One statement failed in ",
            who: &["This statement waited, failed or was slow.\n  \
                 The query history has it as query 3456789abcdef0123456789abcdef012.\n  \
                 SQL excerpt: INSERT INTO `orders` ( `id` , `name` ) VALUES (...)"],
            stages: ONE_OF_SEVEN_HOURS,
            ..trouble("FailingStatement", "mysql.statement-counters", product)
        },
    ]
}

fn of_the_server() -> Vec<Trouble> {
    vec![
        client_wait(&PRIMARY_PRODUCT),
        client_wait(&MARIADB_PRODUCT),
        long_request(&PRIMARY_PRODUCT),
        long_request(&MARIADB_PRODUCT),
        deadlock(&PRIMARY_PRODUCT),
        deadlock(&MARIADB_PRODUCT),
        Trouble {
            title: "Channel orders has a stopped applier. Its last SQL error was 1062.",
            who: &[
                "these logins have changed rows on this server: import.",
                "read_only is off on this replica",
                "The login import likely had a part in it.",
            ],
            asks: &["mysql.replica-writers"],
            ..trouble("ChannelStopped", "mysql.replication", &PRIMARY_PRODUCT)
        },
        Trouble {
            title: "Channel orders receives no transactions. Its last I/O error was 1045.",
            who: &["The login repl is responsible."],
            ..trouble("ChannelStopped", "mysql.replication", &MARIADB_PRODUCT)
        },
        of_a_whole_server(Trouble {
            title: "Failure in the server’s log",
            who: &[
                "MY-010584",
                "The error says what failed. It doesn't say whether the statement, its values or something else",
            ],
            ..trouble("LoggedFailure", "mysql.native-failures", &PRIMARY_PRODUCT)
        }),
        Trouble {
            title: "This instance recorded at least 10 connection refusals at its connection limit between",
            who: &["The application import is responsible."],
            ..trouble("ConnectionRefusals", "mysql.operational", &PRIMARY_PRODUCT)
        },
        Trouble {
            title: "InnoDB undo history grew from 1000000 to 1000001 committed undo logs between",
            who: &["Session 42 keeps the server from cleaning up.", "Who is responsible is known."],
            ..trouble("InnodbPurgeBacklog", "mysql.operational", &PRIMARY_PRODUCT)
        },
        Trouble {
            title: "InnoDB waited for redo-log buffer space 10 times between",
            who: &["Setting innodb_log_buffer_size is responsible."],
            ..trouble("InnodbWaits", "mysql.operational", &PRIMARY_PRODUCT)
        },
        Trouble {
            title: "At the captured increment, only 10000 steps remain from the next AUTO_INCREMENT value for shop.orders.id",
            who: &["shop.orders.id"],
            // The collector reads them once an hour.
            stages: [65 * MINUTE; 3],
            ..trouble("AutoIncrementBoundary", "mysql.sequences", &PRIMARY_PRODUCT)
        },
        of_a_whole_server(Trouble {
            title: "The observing server could not reach Group Replication member db-1:3306.",
            who: &["A member lost its connection to the others."],
            ..trouble("GroupMemberUnreachable", "mysql.group-replication", &PRIMARY_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "The group membership view lists member db-0:3306 in ERROR.",
            who: &["A member lost its connection to the others."],
            ..trouble("GroupMemberError", "mysql.group-replication", &PRIMARY_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "Member db-2:3306 has been missing from its group since a time between",
            who: &["Nobody knows yet why the member is missing.", "The group took db-2:3306 out at"],
            asks: &["mysql.group-member-log"],
            ..trouble("GroupMemberGone", "mysql.group-replication", &PRIMARY_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "Group Replication rolled back at least 10 transactions originating on",
            who: &[
                "the group has refused a COMMIT of these accounts, because another member had changed the same row first: \
                 import@10.0.0.7.",
                "The login import likely had a part in it.",
            ],
            asks: &["mysql.conflict-losers"],
            ..trouble("ReplicationMemberChange", "mysql.group-replication", &PRIMARY_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "Galera rejected at least 10 local transactions during certification on",
            who: &[
                "a COMMIT of these accounts has failed: import@10.0.0.7.",
                "The login import likely had a part in it.",
            ],
            asks: &["mysql.conflict-losers"],
            ..trouble("ReplicationMemberChange", "mariadb.galera", &MARIADB_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "The Galera member reported a non-primary component.",
            who: &["A member lost its connection to the others."],
            ..trouble("GaleraNonPrimary", "mariadb.galera", &MARIADB_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "The Galera member lost its connection to the cluster.",
            who: &["A member lost its connection to the others."],
            ..trouble("GaleraDisconnected", "mariadb.galera", &MARIADB_PRODUCT)
        }),
        of_a_whole_server(Trouble {
            title: "Requests were waiting for MariaDB thread group 1 while a worker exceeded its stall limit",
            who: &[
                "One session is known to have contributed.",
                "Session 43 had run its statement for",
                "SELECT SUM(total) FROM orders WHERE customer = '?'",
                "application exporter; user report; host 10.0.0.7",
            ],
            ..trouble("ThreadPoolGroupStalled", "mariadb.thread-pool", &MARIADB_PRODUCT)
        }),
    ]
}

fn client_wait(product: &ProductDescriptor) -> Trouble {
    Trouble {
        title: "A request waited for its client to take the rows",
        who: &[
            "1 request with the application name exporter waited because its client didn't take the rows.",
            "SELECT `id`, `name` FROM `orders` WHERE `customer_id` = ?",
            "application exporter; user report; host 10.0.0.7",
        ],
        asks: &["mysql.current-request-work"],
        // Nobody may have seen it for a quarter of an hour.
        stages: [6 * MINUTE, 6 * MINUTE, 21 * MINUTE],
        ..trouble("ClientWait", "mysql.activity", product)
    }
}

fn long_request(product: &ProductDescriptor) -> Trouble {
    Trouble {
        title: "Long-running request observation",
        who: &["SELECT COUNT(*) FROM `orders` `o` JOIN `orders` `p`", "user report; host 10.0.0.7"],
        asks: &["mysql.current-request-work"],
        // It can come back within an hour.
        stages: [6 * MINUTE, 6 * MINUTE, 66 * MINUTE],
        ..trouble("LongRequest", "mysql.activity", product)
    }
}

fn deadlock(product: &ProductDescriptor) -> Trouble {
    Trouble {
        title: "Deadlock",
        who: &[
            "UPDATE customers SET state = '?' WHERE id = ?",
            "UPDATE orders SET state = '?' WHERE id = ?",
            "web-1",
            "web-2",
        ],
        ..trouble("Deadlock", "mysql.deadlock-history", product)
    }
}

/// The product with the one trouble. Each of its others stays just below its limit.
fn server(kind: &'static str, version: &'static str) -> Server {
    Server { version, is_replica: false, troubles: Troubles::One(kind) }
}

fn of_a_whole_server(trouble: Trouble) -> Trouble {
    let resource = resource(&server(trouble.kind, version_of(trouble.product)));
    Trouble { subject: CollectionSubject::Shared { resource }, ..trouble }
}

fn resource(server: &Server) -> SharedResourceIdentity {
    instance::decode_member(server.flavor(), &server.member()).unwrap()
}

fn version_of(product: &str) -> &'static str {
    if product == MARIADB_PRODUCT.id { MARIADB } else { MYSQL }
}

fn trouble(kind: &'static str, shown_by: &'static str, product: &ProductDescriptor) -> Trouble {
    let version = version_of(product.id);
    Trouble {
        product: product.id,
        kind,
        shown_by,
        subject: CollectionSubject::Database,
        options: vec![("ssl-mode", "DISABLED".into())],
        title: "",
        who: &[],
        left_out: None,
        asks: &[],
        log: None,
        // Some of them begin a quarter of an hour late, because the others lead to them.
        stages: [30 * MINUTE; 3],
        start: Box::new(move |clock| Box::pin(start(server(kind, version).into(), clock))),
    }
}

/// The server of a recording, and itself as a collector names it. `has` says what it has for the read of the recording.
pub async fn without_trouble(recording: Recording, has: Has) -> (Running, CollectionSubject) {
    let subject = CollectionSubject::Shared { resource: resource(&recording.server) };
    let now = ServerTime::from(SystemTime::now());
    let clock = Arc::new(move || scripted_trouble::Moment { now, lasts_from: now, over_from: now + HOUR });
    let recording = if has == Has::NoRow { recording.without_rows() } else { recording };
    (listen(recording, Some(has), clock).await, subject)
}

/// A server that answers what the recording says, and everything else as the scripted [`Server`] does.
pub async fn start(recording: Recording, clock: Clock) -> Running {
    listen(recording, None, clock).await
}

/// A server without trouble also answers a scan, which finds nothing but what the recording `has`.
async fn listen(recording: Recording, has: Option<Has>, clock: Clock) -> Running {
    let version = recording.server.version;
    let unknown = UnknownStatements::default();
    let (refused, answered) = (unknown.clone(), Answered::default());
    let answers = answered.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let last_session = AtomicU32::default();
    let accepts = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let id = last_session.fetch_add(1, Ordering::Relaxed) + 1;
            let (clock, unknown, answered) = (Arc::clone(&clock), refused.clone(), answers.clone());
            let recording = recording.clone();
            let session = Session { id, recording, has, clock, unknown, answered, statements: 0 };
            // An answer of several packets would wait for the client between them.
            socket.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                // The client can leave at any time.
                drop(scripted_wire::serve(socket, id, version, session).await);
            });
        }
    });
    Running { port, dialled: Dialled::ByTheTest, unknown, server: Box::new(Scripted { accepts, answered }) }
}

/// A server that has a trouble. A test on a real server compares what this one answered with what a real one has.
struct Scripted {
    accepts: JoinHandle<()>,
    answered: Answered,
}
/// Each statement, with its last answer.
pub type Answers = BTreeMap<String, Vec<Rec>>;
type Answered = Arc<Mutex<Answers>>;

/// What such a server has answered until now.
pub fn answers_of(running: &Running) -> Answers {
    std::mem::take(&mut *running.server.downcast_ref::<Scripted>().unwrap().answered.lock().unwrap())
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.accepts.abort();
    }
}

struct Session {
    id: u32,
    recording: Recording,
    has: Option<Has>,
    clock: Clock,
    unknown: UnknownStatements,
    answered: Answered,
    statements: u32,
}

impl Session {
    /// The clock of a test stands still during a read, but a server needs a moment for each statement.
    fn now(&self) -> Moment {
        let scripted_trouble::Moment { now, lasts_from, over_from } = (self.clock)();
        let now = now + self.statements * Duration::from_millis(1);
        let second = |at: scripted_trouble::ServerTime| u64::try_from(at.timestamp()).unwrap();
        let started = second(lasts_from) - UP_BEFORE;
        Moment {
            started,
            up: second(now) - started,
            lasts_from: UP_BEFORE,
            over_from: second(over_from) - started,
            millisecond: now.timestamp_subsec_millis().into(),
        }
    }

    /// What a scan asks first.
    fn about_it(&self) -> Rec {
        Rec::from_values(vec![
            ("database_name", "shop".into()),
            ("names_case", 0_u64.into()),
            ("version", self.recording.server.version.into()),
            ("now", (self.clock)().now.format("%Y-%m-%dT%H:%M:%SZ").to_string().into()),
            ("user_name", "culprit@%".into()),
            ("ps", 1_u64.into()),
        ])
    }
}

impl scripted_wire::Session for Session {
    async fn answer(&mut self, wire: &mut Wire, sql: &str, prepared: bool) -> std::io::Result<()> {
        // Each read has its template in front of its statement.
        let sql = sql
            .split_once("/* culprit:template:")
            .and_then(|(_, rest)| rest.split_once(" */ "))
            .map_or(sql, |(_, sql)| sql);
        if sql == AUTOCOMMIT || ["SET SESSION ", "START TRANSACTION", "ROLLBACK"].iter().any(|own| sql.starts_with(own))
        {
            return wire.ok().await;
        }
        self.statements += 1;
        if self.has == Some(Has::NoRight) && self.recording.is_of_its_read(sql) {
            return wire.error(ACCESS_DENIED).await;
        }
        let rows = match (self.recording.answer(sql, self.now()), self.has) {
            (Some(rows), _) => rows,
            (None, Some(_)) if sql == probe_sql() => vec![self.about_it()],
            (None, Some(_)) => vec![],
            (None, None) => {
                self.unknown.note(sql);
                return wire.error(SYNTAX_ERROR).await;
            }
        };
        let same = rows.iter().map(|row| row.with_fields(&[])).collect();
        self.answered.lock().unwrap().insert(sql.to_owned(), same);
        // The driver has the number of its session from the login.
        let with_its_number = |row: Rec| {
            let of_the_reader =
                row.cells().filter(|(column, value)| column.ends_with("connection_id") && **value == ITS_READER.into());
            let own: Vec<_> = of_the_reader.map(|(column, _)| (column, u64::from(self.id).into())).collect();
            row.with_fields(&own)
        };
        let rows: Vec<_> = rows.into_iter().map(with_its_number).collect();
        wire.rows(&rows, prepared).await
    }
}
