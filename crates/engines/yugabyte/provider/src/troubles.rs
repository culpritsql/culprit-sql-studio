//! The kinds of incidents that only YugabyteDB has, each with a node that has its trouble. Those that every engine can have
//! are here too, as YSQL shows them. A test of the whole collector causes them all.
//!
//! The columns are those that the statements name themselves. What stands in them is as the documentation has it, because
//! no test here has a real cluster.
//! https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/active-session-history-monitor/
//! https://docs.yugabyte.com/stable/explore/observability/yb-pg-stat-get-queries/
use crate::wire::POLICY;
use culprit_pgwire::scripted_server::{Product, Reply, Server};
use culprit_pgwire_host::scripted_rows::reply;
use culprit_protocol::CollectionSubject;
use culprit_read::scripted_trouble::{
    Dialled, Has, Moment, Running, ScriptedLog, ServerTime, Stage, Trouble, UnknownStatements,
};
use culprit_yugabyte_knowledge::{docdb, family::scripted::Answers, own_node::OwnNode, probe, statements::node_member};
use std::{
    iter,
    time::{Duration, SystemTime},
};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// What a statement did in an hour is compared with the three hours before, and three quiet ones end it. The first and the
/// last of them have to be read in full.
const ONE_OF_SEVEN_HOURS: [Duration; 3] =
    [Duration::from_secs(3 * 3_600 + 600), HOUR, Duration::from_secs(3 * 3_600 + 600)];
const DATABASE: &str = "shop";
const DATABASE_OID: &str = "16384";
const SYNTAX_ERROR: &str = "42601";
const ACCESS_DENIED: &str = "42501";
/// The release that the reads have numbers for, as it names itself to a login. The others differ in statements, not in the
/// way through the collector.
const VERSION: &str = "15.12-YB-2026.1.2.0-b0";
const COMPATIBILITY: &str = "150012";
pub(crate) const SETS_UP_A_SESSION: &str = "SET default_transaction_read_only = on";
const ORDERS_OF_A_CUSTOMER: &str = "6012345678901234567";
const CLOSES_A_DAY: &str = "7012345678901234567";
/// What a session that runs the statement shows of it.
const TEXT: &str = "SELECT o.id FROM orders o WHERE o.customer_id = 4711";
const GIBIBYTE: u64 = 1 << 30;
const HARD_LIMIT: u64 = 8 * GIBIBYTE;

/// Name, value, unit and context of settings that nobody has changed. A node has more; these are the ones whose defaults are
/// documented. https://www.postgresql.org/docs/15/runtime-config.html and
/// https://docs.yugabyte.com/stable/reference/configuration/yb-tserver/
const SETTINGS: &[(&str, &str, Option<&str>, &str)] = &[
    ("default_statistics_target", "100", None, "user"),
    ("idle_in_transaction_session_timeout", "0", Some("ms"), "user"),
    ("lock_timeout", "0", Some("ms"), "user"),
    ("max_connections", "300", None, "postmaster"),
    ("pg_stat_statements.max", "5000", None, "postmaster"),
    ("pg_stat_statements.track", "top", None, "superuser"),
    ("pg_stat_statements.track_planning", "off", None, "superuser"),
    ("plan_cache_mode", "auto", None, "user"),
    ("statement_timeout", "0", Some("ms"), "user"),
    ("track_activities", "on", None, "superuser"),
    ("work_mem", "4096", Some("kB"), "user"),
    ("yb_bnl_batch_size", "1024", None, "user"),
    ("yb_fetch_row_limit", "1024", None, "user"),
];

/// A row as text, by column.
type Fields = Vec<(&'static str, Option<String>)>;

pub fn troubles() -> Vec<Trouble> {
    troubles_of(VERSION)
}

/// The same from nodes that say to a login that they have this version. Some statements depend on it.
pub fn troubles_of(version: &'static str) -> Vec<Trouble> {
    let trouble = |kind, id, changes: fn(&mut Node)| trouble(version, kind, id, changes);
    vec![
        Trouble {
            shown_by: "yugabyte.activity",
            title: "A request waited for its client to take the rows",
            who: &[
                "1 request with the application name orders waited because its client didn't take the rows. The connections \
                 came from 10.0.0.7.",
                "The server doesn't say whether the client took any rows between two polls.",
            ],
            // `pg_stat_activity` has it, and no read asks for the statement of one request yet.
            left_out: Some("SELECT o.id FROM orders o WHERE o.customer_id"),
            // Nobody may have seen it for a quarter of an hour.
            stages: [6 * MINUTE, 6 * MINUTE, 21 * MINUTE],
            ..trouble("ClientWait", "3d2d9e10555b4ae2a683a8402505e415", |node| {
                // Every large result waits for its client. It counts once the request takes too long.
                let over = node.at.stage() == Stage::Over;
                let began = node.at.lasts_from - 5 * MINUTE;
                node.runs = Some(Runs { began, waits_for: Some(("Client", "ClientWrite")) })
                    .filter(|request| !over && request.began <= node.at.now);
            })
        },
        Trouble {
            shown_by: "yugabyte.activity",
            title: "Long-running request observation",
            who: &["application orders; user shop_app"],
            // It can come back within an hour.
            stages: [6 * MINUTE, 6 * MINUTE, 66 * MINUTE],
            ..trouble("LongRequest", "3d2d9e10555b4ae2a683a8402505e418", |node| {
                // Nobody knows how long its statement usually takes. Then five minutes are too long.
                let over = node.at.stage() == Stage::Over;
                let began = node.at.lasts_from - 5 * MINUTE;
                node.runs = Some(Runs { began, waits_for: None }).filter(|run| !over && run.began <= node.at.now);
            })
        },
        Trouble {
            shown_by: "yugabyte.statement-counters",
            title: "One statement had ",
            who: &[
                "This statement is responsible for this work, which the server measured.",
                "SQL excerpt: SELECT o.id FROM orders o WHERE o.customer_id = ?",
            ],
            stages: ONE_OF_SEVEN_HOURS,
            ..trouble("HeavyStatement", "3d2d9e10555b4ae2a683a8402505e417", |node| {
                // It runs more than twice as often for an hour. Then it needs 480 seconds of it, and else 215.
                let at = node.at;
                let since_the_start = (at.now - node.started()).num_seconds();
                let usual = |seconds| Counted::calls_of(seconds, since_the_start);
                let lasts = (at.now.min(at.over_from) - at.lasts_from).num_seconds().max(0);
                let orders = usual(215) + Counted::calls_of(265, lasts);
                // No poll meets the other one, so nobody knows its text. Its ID says that its work isn't the first one's.
                node.counted = vec![
                    Counted { statement: ORDERS_OF_A_CUSTOMER, calls: orders },
                    Counted { statement: CLOSES_A_DAY, calls: usual(600) },
                ];
                // A poll meets one of its runs, and each of them is short.
                node.runs = Some(Runs { began: at.now - SECOND, waits_for: None });
            })
        },
        Trouble {
            title: "The storage of node 3d2d9e10555b4ae2a683a8402505e411 is slow, and requests wait for it.",
            who: &[
                "nightly-import, batch@10.0.0.9 likely had a part in it: 71% of the calls",
                "were for query 7012345678901234567.",
                "Some of them went to the same tablets as those of the request that waited.",
            ],
            asks: &["yugabyte.node-work"],
            ..trouble("YsqlStorageWait", "3d2d9e10555b4ae2a683a8402505e411", |node| {
                node.requests = one_below_the_limit_and_one_beyond(&node.at, "slow-disk");
            })
        },
        Trouble {
            title: "Requests on node 3d2d9e10555b4ae2a683a8402505e416 waited for rows that another transaction holds.",
            who: &["The samples don't say which transaction that is."],
            ..trouble("YsqlLockWait", "3d2d9e10555b4ae2a683a8402505e416", |node| {
                node.requests = one_below_the_limit_and_one_beyond(&node.at, "held-row");
            })
        },
        Trouble {
            title: "Tracked memory on TServer 3d2d9e10555b4ae2a683a8402505e412 reached its configured hard limit.",
            who: &["A limit of the service is responsible: tserver_root_memory_limit."],
            ..trouble("TserverMemoryLimit", "3d2d9e10555b4ae2a683a8402505e412", |node| {
                node.tracked = match node.at.stage() {
                    Stage::BelowTheLimit => HARD_LIMIT - 1,
                    Stage::Lasts => HARD_LIMIT,
                    Stage::Over => HARD_LIMIT / 2,
                };
            })
        },
        Trouble {
            title: "Queries on 3d2d9e10555b4ae2a683a8402505e413 exceeded the temporary-file limit several times.",
            who: &["Setting temp_file_limit is responsible."],
            // Five in one hour are too many, so the four before them have to be older than that.
            stages: [90 * MINUTE; 3],
            ..trouble("TempFileLimit", "3d2d9e10555b4ae2a683a8402505e413", |node| {
                let times = |from: ServerTime, times: u32| (0..times).map(move |nth| from + nth * SECOND);
                let before = times(node.at.lasts_from - 70 * MINUTE, 4);
                let ended = before.chain(times(node.at.lasts_from, 5));
                node.ended = ended.map(|at| (at, "temp-file-limit")).collect();
            })
        },
        Trouble {
            title: "A backend on 3d2d9e10555b4ae2a683a8402505e414 was killed by SIGKILL at",
            who: &[
                "The process that was killed ran query 6012345678901234567 for orders, app@10.0.0.7",
                "nightly-import, batch@10.0.0.9 likely had a part in it: in the 30 seconds before",
            ],
            asks: &["yugabyte.node-work"],
            ..trouble("YsqlTermination", "3d2d9e10555b4ae2a683a8402505e414", |node| {
                // One that ended for a reason of its own is nobody's trouble.
                node.ended = vec![(node.at.lasts_from - 9 * MINUTE, "other"), (node.at.lasts_from, "sigkill")];
            })
        },
        Trouble {
            shown_by: "yugabyte.native-failures",
            title: "Failure in the server’s log",
            who: &[
                "SELECT o.id FROM orders o WHERE o.customer_id",
                "application orders; user app; host 10.0.0.7",
                "It happened in database shop.",
            ],
            stages: [6 * MINUTE; 3],
            log: Some(ScriptedLog {
                format: "yugabyte-json",
                server: server_of(FAILS),
                entries: |at| {
                    let failed = (at.stage() == Stage::Lasts).then_some(NO_MEMORY);
                    [Some(DUPLICATE), failed].into_iter().flatten().map(|failed| failed.logged(at.now)).collect()
                },
            }),
            ..trouble("LoggedFailure", FAILS, |_| {})
        },
        Trouble {
            shown_by: "yugabyte.logged-deadlock",
            title: "Failure in the server’s log",
            who: &[
                "Transaction 5b6f3c2e-8d14-4a57-9c1e-000000000002 and another one waited for each other, so YugabyteDB \
                 ended this one. The other one is 5b6f3c2e-8d14-4a57-9c1e-000000000001.",
                "UPDATE stock SET amount",
                "application nightly-import; user batch; host 10.0.0.9",
                "It happened in database shop.",
            ],
            stages: [6 * MINUTE; 3],
            log: Some(ScriptedLog {
                format: "yugabyte-json",
                server: server_of(WAITS_FOR_ITSELF),
                entries: |at| {
                    // Each deadlock is a trouble of its own, so there is only one.
                    let is_now = (at.lasts_from..at.lasts_from + MINUTE).contains(&at.now);
                    let failed = is_now.then_some(DEADLOCK);
                    [Some(DUPLICATE), failed].into_iter().flatten().map(|failed| failed.logged(at.now)).collect()
                },
            }),
            ..trouble("LoggedFailure", WAITS_FOR_ITSELF, |_| {})
        },
    ]
}

const FAILS: &str = "3d2d9e10555b4ae2a683a8402505e419";
const WAITS_FOR_ITSELF: &str = "3d2d9e10555b4ae2a683a8402505e41a";

fn server_of(node: &str) -> Option<CollectionSubject> {
    node_member(node).map(|resource| CollectionSubject::Shared { resource })
}

/// A statement that the node ended with an error.
#[derive(Clone, Copy)]
struct Failed {
    client: Client,
    code: &'static str,
    message: &'static str,
    detail: &'static str,
    statement: &'static str,
}

/// The shop refuses one every minute, and that's no trouble of the node.
const DUPLICATE: Failed = Failed {
    client: ORDERS,
    code: "23505",
    message: r#"duplicate key value violates unique constraint \"customers_email_key\""#,
    detail: "Key (email)=(jo@example.test) already exists.",
    statement: "INSERT INTO customers (email) VALUES ('jo@example.test')",
};
const NO_MEMORY: Failed = Failed {
    client: ORDERS,
    code: "53200",
    message: "out of memory",
    detail: "Failed on request of size 1048576.",
    statement: TEXT,
};
/// As a node of 2026.1.2.0 wrote it. The application gets 40P01.
const DEADLOCK: Failed = Failed {
    client: IMPORT,
    code: "YB004",
    message: "deadlock detected (query layer retry isn't possible because this is not the first command in the \
              transaction. Consider using READ COMMITTED isolation level.)",
    detail: "Transaction 5b6f3c2e-8d14-4a57-9c1e-000000000002 aborted due to a deadlock: \
             <1798746632680919>5b6f3c2e-8d14-4a57-9c1e-000000000001->\
             <1798746632681631>5b6f3c2e-8d14-4a57-9c1e-000000000002->: kDeadlock [repeatable read]",
    statement: "UPDATE stock SET amount = amount - 3 WHERE article = 4711",
};

impl Failed {
    /// The line in the JSON log. A node leaves out what it has nothing for.
    fn logged(self, at: ServerTime) -> String {
        let Self { client, code, message, detail, statement } = self;
        let session_start = at - HOUR;
        let (pid, query) = (client.process.to_string(), client.query);
        let line = [
            ("timestamp", at.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string()),
            ("user", client.login.into()),
            ("dbname", DATABASE.into()),
            ("pid", pid),
            ("remote_host", client.host.into()),
            ("remote_port", "51710".into()),
            ("session_id", "6870c1a2.1270".into()),
            ("line_num", "1".into()),
            ("ps", "idle".into()),
            ("session_start", session_start.format("%Y-%m-%d %H:%M:%S UTC").to_string()),
            ("vxid", "4/42".into()),
            ("txid", "0".into()),
            ("error_severity", "ERROR".into()),
            ("state_code", code.into()),
            ("message", message.into()),
            ("detail", detail.into()),
            ("statement", statement.into()),
            ("application_name", client.application.into()),
            ("backend_type", "client backend".into()),
            ("query_id", query.into()),
        ];
        let numbers = ["pid", "remote_port", "line_num", "txid", "query_id"];
        let fields = line.map(|(name, value)| match numbers.contains(&name) {
            true => format!("\"{name}\":{value}"),
            false => format!("\"{name}\":\"{value}\""),
        });
        format!("{{{}}}\n", fields.join(","))
    }
}

/// What the driver sends in front of each read without a list, in the same message.
fn in_front_of_a_read() -> String {
    let setting = POLICY.before_each_read.unwrap();
    format!("{}; ", culprit_pgwire::rows::decorate(setting, POLICY.statement_suffix))
}

/// A node that names itself like this release, with its own answer to each statement.
pub(crate) async fn server(
    version: &'static str,
    answers: impl Fn(&str, &[String]) -> Reply + Send + Sync + 'static,
) -> Server {
    Server::start_as(Product { version, in_front: Some(in_front_of_a_read()) }, answers).await
}

/// A node of this release that gives recorded answers, and what nobody has recorded.
pub async fn node_that_answers(version: &'static str, recorded: Answers) -> (Server, UnknownStatements) {
    let unknown = UnknownStatements::default();
    let refused = unknown.clone();
    let answers = move |sql: &str, _: &[String]| match recorded.rows(sql) {
        _ if sql.starts_with(SETS_UP_A_SESSION) => Reply::Empty,
        Some(rows) => reply(rows),
        None => {
            refused.note(sql);
            Reply::Refuse(SYNTAX_ERROR)
        }
    };
    (server(version, answers).await, unknown)
}

/// A healthy node with an empty catalog, for a scan too. `has` says what it has for the read with this recording.
pub async fn without_trouble(recording: Answers, has: Has) -> Running {
    let now = ServerTime::from(SystemTime::now());
    let answers = move |sql: &str, asked_about: &[String]| match (recording.rows(sql), has) {
        (Some(rows), Has::ItsExample) => reply(rows),
        (Some(_), Has::NoRow) => Reply::Empty,
        (Some(_), Has::NoRight) => Reply::Refuse(ACCESS_DENIED),
        (None, _) => {
            let at = Moment { now, lasts_from: now, over_from: now + HOUR };
            Node::healthy(at, VERSION, "3d2d9e10555b4ae2a683a8402505e411")
                .answers(sql, asked_about)
                .unwrap_or(Reply::Empty)
        }
    };
    running(server(VERSION, answers).await, UnknownStatements::default())
}

fn running(server: Server, unknown: UnknownStatements) -> Running {
    Running { port: server.port, dialled: Dialled::ByTheTest, unknown, server: Box::new(server) }
}

/// `changes` makes a healthy node into the one with the trouble, at each look at it.
fn trouble(version: &'static str, kind: &'static str, node: &'static str, changes: fn(&mut Node)) -> Trouble {
    Trouble {
        product: culprit_yugabyte_portable::PRIMARY_PRODUCT.id,
        kind,
        shown_by: "yugabyte.operational",
        subject: CollectionSubject::Database,
        options: vec![("sslmode", "disable".into())],
        title: "",
        who: &[],
        left_out: None,
        asks: &[],
        log: None,
        // One read in five minutes looks back so far.
        stages: [15 * MINUTE; 3],
        start: Box::new(move |clock| {
            Box::pin(async move {
                let unknown = UnknownStatements::default();
                let refused = unknown.clone();
                let server = server(version, move |sql, asked_about| {
                    let mut node = Node::healthy(clock(), version, node);
                    changes(&mut node);
                    node.answers(sql, asked_about).unwrap_or_else(|| {
                        refused.note(sql);
                        Reply::Refuse(SYNTAX_ERROR)
                    })
                });
                running(server.await, unknown)
            })
        }),
    }
}

/// A request that stores a change.
struct Request {
    number: u32,
    from: ServerTime,
    waits: Duration,
    /// What its call to the storage waits for, as the statement about long waits names it.
    call: &'static str,
}

/// The limit is half a minute.
fn one_below_the_limit_and_one_beyond(at: &Moment, call: &'static str) -> Vec<Request> {
    let one = |number, from, seconds| Request { number, from, waits: seconds * SECOND, call };
    vec![one(1, at.lasts_from - 9 * MINUTE, 29), one(2, at.lasts_from, 90)]
}

/// The request that a poll finds.
struct Runs {
    began: ServerTime,
    /// The kind of its wait and the wait itself, which every look at it finds.
    waits_for: Option<(&'static str, &'static str)>,
}

/// What the node counted of a statement since it started. Each call took a millisecond and brought a row.
struct Counted {
    statement: &'static str,
    calls: i64,
}

impl Counted {
    /// The calls in so many seconds of a statement that runs for this part of every hour, also in seconds.
    fn calls_of(part_of_an_hour: i64, seconds: i64) -> i64 {
        seconds * part_of_an_hour * 1_000 / 3_600
    }
}

/// Who works on the node.
#[derive(Clone, Copy)]
struct Client {
    application: &'static str,
    login: &'static str,
    host: &'static str,
    process: u32,
    query: &'static str,
    statement: &'static str,
}

const IMPORT: Client = Client {
    application: "nightly-import",
    login: "batch",
    host: "10.0.0.9",
    process: 4_820,
    query: "7012345678901234567",
    statement: "INSERT INTO stock SELECT * FROM delivered WHERE delivery = 4711",
};
const ORDERS: Client = Client {
    application: "orders",
    login: "app",
    host: "10.0.0.7",
    process: 4_711,
    query: ORDERS_OF_A_CUSTOMER,
    statement: "SELECT o.id FROM orders o WHERE o.customer_id = 4711",
};
/// A parallel process of a query. The node writes 0 for its login, and nothing for what it doesn't know.
const PARALLEL: Client =
    Client { application: "", login: "", host: "", process: 3_537, query: "6588128542711331986", statement: "" };

const SAMPLE: [&str; 7] = ["at", "query", "component", "kind", "event", "weight", "node"];
const LONG_WAIT: [&str; 8] = ["node", "request", "query", "session_on", "shown", "process", "first", "last"];

/// Everything that the views of a node show at one moment. A trouble changes some of it.
struct Node {
    at: Moment,
    version: &'static str,
    id: &'static str,
    requests: Vec<Request>,
    /// The memory that the tablet server has counted, in bytes.
    tracked: u64,
    /// The queries that the server ended, each with the reason that the statement itself reads from the view.
    ended: Vec<(ServerTime, &'static str)>,
    runs: Option<Runs>,
    counted: Vec<Counted>,
}

fn some(value: impl ToString) -> Option<String> {
    Some(value.to_string())
}

impl Node {
    fn healthy(at: Moment, version: &'static str, id: &'static str) -> Self {
        let tracked = 3 * GIBIBYTE;
        Self { at, version, id, requests: vec![], tracked, ended: vec![], runs: None, counted: vec![] }
    }

    /// The answer to one statement, which can name what it asks about. Each is known by a part that no other has.
    fn answers(&self, sql: &str, asked_about: &[String]) -> Option<Reply> {
        let has = |part: &str| sql.contains(part);
        // Before the driver binds the list of a statement, it asks which columns there are.
        let bound = |at: usize| asked_about.get(at).map_or("0", String::as_str);
        let window = || (bound(0), bound(1));
        let own_node = OwnNode::of_login(Some(self.version));
        let reply = if has(SETS_UP_A_SESSION) {
            Reply::Empty
        } else if has("SELECT pg_catalog.set_config('statement_timeout', '") {
            rows([vec![("statement_timeout", some("1s"))]])
        } else if has("pg_stat_get_activity(pg_catalog.pg_backend_pid())") {
            // Behind a pooler, the process that answers isn't the one of the login. So the collector can't name it.
            let (now, started) = (iso(self.at.now), iso(self.started()));
            let backend = format!(r#"{{"pid":910001,"started":"{now}","server_started":"{started}"}}"#);
            let session = format!(r#"{{"backend":{backend},"recorded_at":"{now}","server":null}}"#);
            rows([vec![("session", some(session)), ("statement_timeout", some("0")), ("sending_timeout", some("0"))]])
        } else if has(" AS rpc_metrics") {
            // A read that has asked who the node is asks only for the rest.
            let asked = self.identity().into_iter().filter(|_| has(&probe::probe_sql()));
            rows([asked.chain(instruments(own_node)).collect()])
        } else if has(&probe::identity_sql(own_node)) {
            rows([self.identity().into_iter().chain([("node", some(self.id)), ("backend", some(4_100))]).collect()])
        } else if has(&own_node.sql()) {
            rows([vec![("node", some(self.id))]])
        } else if has(probe::BACKEND_PID_SQL) {
            rows([vec![("backend", some(4_100))]])
        } else if has(&docdb::clock_sql()) {
            rows([vec![("at", some(iso(self.at.now)))]])
        } else if has("FROM pg_catalog.yb_servers()") {
            let host = has("host::text AS host").then(|| ("host", some("10.0.0.5")));
            rows([iter::once(("node", some(self.id))).chain(host).collect()])
        } else if has("FROM pg_catalog.pg_stat_database WHERE datid=") {
            rows([vec![
                ("id", some(DATABASE_OID)),
                ("sessions", some(14)),
                ("commits", some(91_204_331)),
                ("rollbacks", some(1_204)),
                ("deadlocks", some(0)),
                ("conflicts", some(0)),
                ("reset", None),
            ]])
        } else if has("FROM pg_catalog.yb_servers_metrics()") {
            rows([self.resources()])
        } else if has(" AS sampled_every") {
            let (start, end) = window();
            let bounds = vec![("start", epoch(start)), ("end", epoch(end))];
            rows([bounds.into_iter().chain([("all_stats", some("t")), ("sampled_every", some(1_000))]).collect()])
        } else if has("SELECT DISTINCT ON (pid)") {
            rows(self.work([(IMPORT, 5 * GIBIBYTE), (ORDERS, GIBIBYTE), (PARALLEL, GIBIBYTE / 16)]))
        } else if has(" AS same_tablets") {
            rows(self.work([(IMPORT, 4_260), (ORDERS, 1_500), (PARALLEL, 240)]))
        } else if has(" AS may_set") {
            // An optional right, and this node knows by itself who worked on it.
            rows([vec![("has_view", some("t")), ("is_on", some("f")), ("may_set", some("f"))]])
        } else if has("FROM pg_catalog.yb_active_session_history(") && has(" AS weight") {
            let (start, end) = window();
            self.samples(epoch(start)?.as_str(), epoch(end)?.as_str())
        } else if has("FROM pg_catalog.yb_active_session_history") && has("rpc_request_id AS call") {
            let (start, end) = window();
            self.long_waits(epoch(start)?.as_str(), epoch(end)?.as_str())
        } else if has("FROM pg_catalog.yb_terminated_queries") {
            let (start, end) = window();
            self.terminations(epoch(start)?.as_str(), epoch(end)?.as_str())
        } else if has(" AS allowed") {
            let (start, end) = window();
            rows([vec![("start", epoch(start)), ("end", epoch(end)), ("allowed", some("t"))]])
        } else if has("rows_in_scope") {
            rows([self.runs.as_ref().map_or_else(|| self.nobody(), |request| self.runs(request))])
        } else if has("pg_catalog.array_position($1::int8[],s.query_id) AS place") {
            // A session shows its statement, and a read asks for the texts of those that it doesn't know.
            let is_asked = asked_about.iter().any(|asked| asked == ORDERS_OF_A_CUSTOMER);
            let shown = self.runs.iter().filter(|_| is_asked).map(|_| {
                vec![
                    ("observed_at", some(iso(self.at.now))),
                    ("query_id", some(ORDERS_OF_A_CUSTOMER)),
                    ("user_id", some("16391")),
                    ("query", some(TEXT)),
                    ("query_bytes", some(TEXT.len())),
                    ("query_cut", some(false)),
                ]
            });
            rows_or(&["observed_at", "query_id", "user_id", "query", "query_bytes", "query_cut"], shown)
        } else if has(" AS too_many_locks") {
            // Nobody waits for a lock. The statement got its three settings.
            let nobody = [
                "too_many_locks",
                "waiter",
                "tablet",
                "blocker",
                "kind",
                "statements",
                "longest_ms",
                "shortest_ms",
                "object",
                "index",
                "blocker_node",
            ];
            let seen = [("observed_at", some(iso(self.at.now))), ("settings", some(3)), ("transactions", some(0))];
            rows([seen.into_iter().chain(nobody.map(|column| (column, None))).collect()])
        } else if has(") AS trusted") {
            rows([vec![("trusted", some("t"))]])
        } else if has("SELECT attname::text AS attname") {
            let columns = ["userid", "dbid", "queryid", "query", "calls", "rows", "total_exec_time", "toplevel"];
            rows(columns.map(|column| vec![("attname", some(column))]))
        } else if has("count(*)::text AS statements") {
            // There are more places than statements, so no amount is the least one with a place.
            let least = ["w0", "w1", "w2", "w3", "w4"].map(|place| (place, None));
            // The sum over no statement is NULL, not 0.
            let all = (!self.counted.is_empty()).then(|| self.counted.iter().map(|one| one.calls).sum::<i64>());
            let sums = ["calls", "rows", "total_exec_time"].map(|sum| (sum, all.and_then(some)));
            let statements = [("statements", some(self.counted.len()))];
            rows([statements.into_iter().chain(least).chain(sums).collect()])
        } else if has("\"pg_stat_statements\"(") {
            rows_or(&["queryid"], self.counted.iter().map(|one| self.counters(one)))
        } else if has("FROM pg_catalog.pg_settings WHERE name=ANY(") {
            settings()
        } else if [
            "WHERE c.relkind IN ('r','p','m')",
            " AS indexrelid FROM pg_catalog.pg_index x",
            "FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i",
        ]
        .into_iter()
        .any(has)
        {
            // It has no table yet.
            rows_or(&["native_id"], [])
        } else {
            return None;
        };
        Some(reply)
    }

    /// Before anything else that a trouble shows.
    fn started(&self) -> ServerTime {
        self.at.lasts_from - Duration::from_secs(40 * 86_400)
    }

    fn identity(&self) -> Fields {
        vec![
            ("version", some(format!("PostgreSQL {}", self.version))),
            ("compatibility", some(COMPATIBILITY)),
            ("database", some(DATABASE)),
            ("oid", some(DATABASE_OID)),
            ("now", some(iso(self.at.now))),
            ("started", some(iso(self.started()))),
            ("role_oid", some("16390")),
            ("all_stats", some("t")),
        ]
    }

    /// `yb_servers_metrics` has every number as a text.
    fn resources(&self) -> Fields {
        vec![
            ("uuid", some(self.id)),
            ("status", some("OK")),
            ("cpu_user", some("0.214000")),
            ("cpu_system", some("0.031000")),
            ("total", some(16 * GIBIBYTE)),
            ("available", some(6 * GIBIBYTE)),
            ("free", some(2 * GIBIBYTE)),
            ("tracked", some(self.tracked)),
            ("hard_limit", some(HARD_LIMIT)),
            ("soft_limit", some(HARD_LIMIT / 100 * 85)),
        ]
    }

    /// The looks at this request, one in a second.
    fn looks_at<'a>(
        &self,
        request: &'a Request,
        from: &'a str,
        until: &'a str,
    ) -> impl Iterator<Item = ServerTime> + 'a {
        let now = self.at.now;
        let looks = (0..=request.waits.as_secs()).map(|second| request.from + Duration::from_secs(second));
        looks.filter(move |at| *at <= now && (from..until).contains(&iso(*at).as_str()))
    }

    /// Who worked on the node: how many calls its storage got from each of them, or their memory.
    fn work<const N: usize>(&self, clients: [(Client, u64); N]) -> [Fields; N] {
        let total: u64 = clients.iter().map(|(_, amount)| amount).sum();
        clients.map(|(client, amount)| self.worked(client, amount, total))
    }

    fn worked(&self, client: Client, amount: u64, of: u64) -> Fields {
        let Client { application, login, host, process, query, statement } = client;
        let known = |text: &str| some(text).filter(|text| !text.is_empty());
        let in_the_list = |value: Option<String>| value.filter(|_| !login.is_empty());
        let killed = !self.ended.is_empty();
        vec![
            ("login", known(login)),
            ("database", some(DATABASE)),
            ("application", known(application)),
            ("host", known(host)),
            ("session_on", some(self.id)),
            ("process", some(process)),
            ("started", in_the_list(some(iso(self.started())))),
            ("query", some(query)),
            ("database_oid", some(DATABASE_OID)),
            ("userid", some(if login.is_empty() { "0" } else { "16391" })),
            ("amount", some(amount)),
            ("sessions", some(1)),
            ("same_tablets", (!killed).then(|| (query == IMPORT.query).to_string())),
            ("ended", some(killed && query == ORDERS.query)),
            ("total", some(of)),
            ("statement", known(statement)),
            ("statement_bytes", in_the_list(some(statement.len()))),
            ("statement_cut", in_the_list(some(false))),
        ]
    }

    /// The newest first.
    fn samples(&self, from: &str, until: &str) -> Reply {
        let mut shown: Vec<_> = self.requests.iter().flat_map(|request| self.looks_at(request, from, until)).collect();
        shown.sort_by_key(|at| std::cmp::Reverse(*at));
        let sample = |at: ServerTime| {
            let values = [
                some(iso(at)),
                some(ORDERS_OF_A_CUSTOMER),
                some("YSQL"),
                some("RPCWait"),
                some("StorageFlush"),
                some("1"),
                some(self.id),
            ];
            iter::zip(SAMPLE, values).collect::<Fields>()
        };
        rows_or(&SAMPLE, shown.into_iter().map(sample))
    }

    /// The call of each request that waited, and then its session, which shows for as long that it stores its changes.
    fn long_waits(&self, from: &str, until: &str) -> Reply {
        let seen = |request| {
            let looks: Vec<_> = self.looks_at(request, from, until).collect();
            let (first, last) = (*looks.first()?, *looks.last()?);
            // The statement leaves out what is shorter.
            ((last - first).num_seconds() >= 5).then_some((request, first, last))
        };
        let seen: Vec<_> = self.requests.iter().filter_map(seen).collect();
        let line =
            |(request, first, last): &(&Request, ServerTime, ServerTime), shown: &str, process: Option<String>| {
                let values = [
                    some(self.id),
                    some(format!("5b6f3c2e-8d14-4a57-9c1e-00000000000{}", request.number)),
                    some(ORDERS_OF_A_CUSTOMER),
                    some(self.id),
                    some(shown),
                    process,
                    some(iso(*first)),
                    some(iso(*last)),
                ];
                iter::zip(LONG_WAIT, values).collect::<Fields>()
            };
        let calls = seen.iter().map(|one| line(one, one.0.call, None));
        let sessions = seen.iter().map(|one| line(one, "StorageFlush", some(4_710 + one.0.number)));
        rows_or(&LONG_WAIT, calls.chain(sessions))
    }

    fn terminations(&self, from: &str, until: &str) -> Reply {
        let is_shown =
            |ended: &&(ServerTime, &str)| ended.0 <= self.at.now && (from..until).contains(&iso(ended.0).as_str());
        let shown = self.ended.iter().rev().filter(is_shown).map(|(at, reason)| {
            vec![
                ("query", some(ORDERS_OF_A_CUSTOMER)),
                ("node", some(self.id)),
                ("started", some(iso(*at - 4 * SECOND))),
                ("ended", some(iso(*at))),
                ("reason", some(reason)),
            ]
        });
        rows_or(&["query", "node", "started", "ended", "reason"], shown)
    }

    /// The columns that the node says it has. The settings of its extension are the documented ones.
    fn counters(&self, counted: &Counted) -> Fields {
        let calls = || some(counted.calls);
        vec![
            ("userid", some("16391")),
            ("dbid", some(DATABASE_OID)),
            ("queryid", some(counted.statement)),
            ("observed_at", some(iso(self.at.now))),
            ("toplevel", some("t")),
            ("calls", calls()),
            ("rows", calls()),
            ("total_exec_time", calls()),
            ("temp_blks_read", None),
            ("temp_blks_written", None),
            ("temp_blk_read_time", None),
            ("temp_blk_write_time", None),
            ("temp_block_bytes", some(8_192)),
            ("all_reset", some(iso(self.started()))),
            ("removals", some(0)),
        ]
    }

    /// What a poll shows of the one request that runs. The names are those that YSQL has from PostgreSQL.
    fn runs(&self, request: &Runs) -> Fields {
        let began = request.began;
        let elapsed = some((self.at.now - began).num_milliseconds());
        let (kind, wait) = request.waits_for.unzip();
        let mut row = self.nobody();
        let shown = [
            ("pid", some(4_720)),
            ("backend_start", some(iso(self.at.lasts_from - 10 * HOUR))),
            ("query_start", some(iso(began))),
            ("transaction_start", some(iso(began))),
            ("database_oid", some(DATABASE_OID)),
            ("database", some(DATABASE)),
            ("backend_type", some("client backend")),
            ("username", some("shop_app")),
            ("application_name", some("orders")),
            ("host", some("10.0.0.7")),
            ("state", some("active")),
            ("wait_event_type", kind.and_then(some)),
            ("wait_event", wait.and_then(some)),
            ("elapsed_ms", elapsed.clone()),
            ("transaction_ms", elapsed.clone()),
            ("idle_ms", elapsed),
            ("query_id", some(ORDERS_OF_A_CUSTOMER)),
            ("rows_in_scope", some(1)),
            ("waiting_rows", some(u8::from(request.waits_for.is_some()))),
            ("running_rows", some(1)),
        ];
        for (column, value) in shown {
            row.iter_mut().find(|(name, _)| *name == column).unwrap().1 = value;
        }
        row
    }

    /// The time of a poll stands in a row of its own if it finds nobody.
    fn nobody(&self) -> Fields {
        const EMPTY: [&str; 21] = [
            "pid",
            "backend_start",
            "query_start",
            "transaction_start",
            "database_oid",
            "database",
            "backend_type",
            "username",
            "application_name",
            "host",
            "state",
            "wait_event_type",
            "wait_event",
            "elapsed_ms",
            "transaction_ms",
            "idle_ms",
            "query_id",
            "transaction_id",
            "last_statement",
            "last_statement_bytes",
            "last_statement_cut",
        ];
        let counts = ["rows_in_scope", "lock_waiting_rows", "waiting_rows", "running_rows", "left_open_rows"];
        let sums = counts.map(|sum| (sum, some(0)));
        let nobody = EMPTY.map(|column| (column, None));
        [("observed_at", some(iso(self.at.now)))].into_iter().chain(nobody).chain(sums).collect()
    }
}

/// A node of a maintained release has every one of them but the views of a whole cluster. Those came with the function for
/// the own node, in 2026.1, and only an administrator switches them on.
/// https://github.com/yugabyte/yugabyte-db/blob/v2025.2.9.1/src/postgres/src/backend/utils/misc/guc.c
fn instruments(own_node: OwnNode) -> impl Iterator<Item = (&'static str, Option<String>)> {
    let global_views = (own_node == OwnNode::Function).then(|| "f".into());
    let shown = ["ash_request_ids", "ash_sessions", "metrics", "rpc_metrics", "statement_info"];
    let shown = shown.map(|name| (name, some("t")));
    shown
        .into_iter()
        .chain([("cluster_statements", some("f"))])
        .chain([("global_views", global_views), ("statement_schema", some("pg_catalog"))])
}

fn settings() -> Reply {
    rows(SETTINGS.iter().map(|(name, value, unit, context)| {
        vec![
            ("name", some(name)),
            ("setting", some(value)),
            ("unit", unit.and_then(some)),
            ("boot_value", some(value)),
            ("reset_value", some(value)),
            ("source", some("default")),
            ("reset_source", None),
            ("context", some(context)),
            ("pending_restart", some("f")),
        ]
    }))
}

/// As the statements write a time: in UTC, with microseconds.
fn iso(at: ServerTime) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// The same for a time that a statement got as seconds since 1970, as `to_timestamp` reads them.
fn epoch(seconds: &str) -> Option<String> {
    let microseconds = (seconds.parse::<f64>().ok()? * 1e6).round();
    ServerTime::from_timestamp_micros(microseconds as i64).map(iso)
}

fn rows(rows: impl IntoIterator<Item = Fields>) -> Reply {
    rows_or(&[], rows)
}

/// `empty` are the columns of an answer without a row.
fn rows_or(empty: &[&'static str], rows: impl IntoIterator<Item = Fields>) -> Reply {
    let mut names = empty.to_vec();
    let mut values = vec![];
    for row in rows {
        names = row.iter().map(|(name, _)| *name).collect();
        values.push(row.into_iter().map(|(_, value)| value).collect());
    }
    Reply::Rows(names, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{YugabyteProvider, approval::ReadApproval};
    use culprit_model::{
        Result, SourceFailure,
        coverage::{SourcePart, WhyPartial},
    };
    use culprit_protocol::{
        CollectionBudget, RecipePurpose, SnapshotScope, SourceShutdown, connection::ConnectionSpec,
    };
    use culprit_read::{NativeFrozenCapture as _, NativePagedCapture};
    use culprit_yugabyte_knowledge::reads::{Form, Listed as _, READS, RELEASES, Read, operational::Operational};
    use std::sync::Arc;

    /// The test of the whole collector takes minutes, so a statement without an answer shows here first.
    #[tokio::test]
    async fn the_driver_gets_an_answer_from_each_node_to_every_read_that_a_schedule_can_have() {
        let mut wrong = vec![];
        let versions = RELEASES.iter().map(|release| &*format!("15.12-YB-{}.0.0-b1", release.name).leak());
        for (version, trouble) in
            versions.flat_map(|version| troubles_of(version).into_iter().map(move |t| (version, t)))
        {
            let lasts_from = ServerTime::from(SystemTime::now()) - 2 * MINUTE;
            let over_from = lasts_from + 60 * MINUTE;
            let clock = move || Moment { now: SystemTime::now().into(), lasts_from, over_from };
            let running = (trouble.start)(Arc::new(clock)).await;
            let provider = provider(running.port, trouble.options);
            for scheduled in READS.iter().filter(|read| read.declared.purpose == RecipePurpose::Baseline) {
                match read(&provider, scheduled).await {
                    Ok(true) => {}
                    other => {
                        wrong.push(format!("{} on {version} asks {}: {other:?}", trouble.kind, scheduled.declared.id))
                    }
                }
            }
            let unknown = running.unknown.all().into_iter();
            wrong.extend(unknown.map(|sql| format!("{} on {version}: no answer to {sql}", trouble.kind)));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    fn provider(port: u16, options: Vec<(&'static str, String)>) -> YugabyteProvider {
        let spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(port),
            user: Some("culprit".into()),
            password: Some("made up".into()),
            database: Some(DATABASE.into()),
            options: options.into_iter().map(|(name, value)| (name.into(), value)).collect(),
            ..Default::default()
        };
        YugabyteProvider::new(&spec).unwrap()
    }

    /// While a node waits for the others, it doesn't see that the time of its statement is over. If this side stopped the
    /// statement meanwhile, the session would be gone, and everything that the read has with it.
    #[tokio::test]
    async fn a_question_to_all_nodes_that_ends_long_after_its_limit_costs_only_its_own_answer() {
        const LIMIT: Duration = Duration::from_millis(300);
        const RESOURCES: &str = "yb_servers_metrics()";
        const WAITS: &str = "gv$yb_active_session_history\" WHERE";
        const NODES: [&str; 2] = ["3d2d9e10555b4ae2a683a8402505e411", "3d2d9e10555b4ae2a683a8402505e412"];
        // The other node can have the reason even if all of them together gave no answer in time.
        for (late, source) in [
            (&[RESOURCES][..], "yb_servers_metrics"),
            (&[WAITS], "long-request-waits"),
            (&[RESOURCES, WAITS], "yb_servers_metrics"),
        ] {
            let lasts_from = ServerTime::from(SystemTime::now()) - 2 * MINUTE;
            let node = move |sql: &str, asked_about: &[String]| {
                let at = Moment { now: SystemTime::now().into(), lasts_from, over_from: lasts_from + 60 * MINUTE };
                // This node has no sample that says why the request waited, so it has to ask the others.
                let requests = one_below_the_limit_and_one_beyond(&at, "StorageFlush");
                if late.iter().any(|text| sql.contains(text)) {
                    Reply::TimeOutAfter(3 * LIMIT)
                } else if sql.contains(" AS may_set") {
                    rows([vec![("has_view", some("t")), ("is_on", some("f")), ("may_set", some("t"))]])
                } else if sql.contains("set_config('yb_enable_global_views'") {
                    rows([vec![("all_nodes", some("on"))]])
                } else if sql.contains("FROM pg_catalog.yb_servers()") {
                    rows(NODES.map(|id| vec![("node", some(id))]))
                } else if sql.contains(WAITS) {
                    rows_or(&LONG_WAIT, [])
                } else if sql.contains(RESOURCES) {
                    rows(NODES.map(|id| Node::healthy(at, VERSION, id).resources()))
                } else {
                    let node = Node { requests, ..Node::healthy(at, VERSION, NODES[0]) };
                    node.answers(sql, asked_about).unwrap_or_else(|| panic!("no answer to {sql}"))
                }
            };
            let server = server(VERSION, node).await;
            let provider = provider(server.port, vec![("sslmode", "disable".into())]);
            let budget =
                CollectionBudget { statement_timeout_ms: LIMIT.as_millis() as u32, ..Operational::DECLARED.limit };
            let mut read = provider.read_operational(&budget, ReadApproval::default());
            read.describe().await.unwrap();
            read.begin().await.unwrap_or_else(|error| panic!("{source} cost the whole read: {error:?}"));
            read.next_batch().await.unwrap();
            let end = read.recheck().await.unwrap();
            assert!(end.unchanged);
            for scope in end.scopes {
                match &scope {
                    SnapshotScope::NotApplicable { .. } => panic!("this node has all of them: {}", scope.source()),
                    SnapshotScope::Unavailable { failure, .. } => {
                        assert_eq!((scope.source(), source), ("yb_servers_metrics", "yb_servers_metrics"));
                        assert_eq!(failure, &SourceFailure::not_in_time(LIMIT));
                    }
                    SnapshotScope::Available { part, .. } => {
                        let is_open = scope.source() == "long-request-waits" && late.contains(&WAITS);
                        let silent = is_open.then_some(SourcePart::Because(WhyPartial::SilentMembers));
                        assert_eq!(part, &silent, "{} without {source}", scope.source());
                    }
                }
            }
            assert_eq!(read.close().await, SourceShutdown::Quiescent);
        }
    }

    /// Whether it has everything of one node.
    async fn read(provider: &YugabyteProvider, read: &'static Read) -> Result<bool> {
        let budget = read.declared.limit.clone();
        let approval = ReadApproval::default();
        match read.form {
            Form::Activity => {
                let mut poll = provider.read_activity(&budget, approval);
                let verified = match poll.observe().await {
                    Ok(frame) => poll.verify().await.map(|same| same && frame.snapshot.coverage.stopped.is_none()),
                    Err(error) => Err(error),
                };
                let closed = poll.close().await;
                verified.map(|is_whole| is_whole && closed == SourceShutdown::Quiescent)
            }
            Form::Operational => whole(provider.read_operational(&budget, approval)).await,
            Form::Pages(_) => whole(provider.read_page_stream(read.in_pages().unwrap(), &budget, approval)).await,
            Form::MaintenanceProgress | Form::NodeWork => panic!("no schedule has {}", read.declared.id),
        }
    }

    async fn whole(mut capture: impl NativePagedCapture) -> Result<bool> {
        let read = async {
            capture.describe().await?;
            capture.begin().await?;
            while !capture.next_batch().await?.complete {}
            let recheck = capture.recheck().await?;
            let is_whole = |scope: &SnapshotScope| {
                scope.is_whole() && matches!(scope, SnapshotScope::Available { part: None, .. })
            };
            Ok(recheck.unchanged && recheck.scopes.iter().all(is_whole))
        };
        let read = read.await;
        let closed = capture.close().await;
        read.map(|is_whole| is_whole && closed == SourceShutdown::Quiescent)
    }
}
