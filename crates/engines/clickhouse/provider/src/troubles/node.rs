//! What a node with one trouble answers. It gets the same statement twice a minute, and its log of queries has each run.
use super::{
    MINUTE,
    http::{ACCESS_DENIED, SYNTAX_ERROR, Statement},
    minutes::{self, Shortage},
    tables::{self, OfTables},
};
use culprit_clickhouse_knowledge::{
    evidence::ClickHousePressureEvent,
    lost_read::IDENTIFY,
    reads::{
        self, Activity, Columns, DeclaredRead, IDENTITY_SQL, Identity, LogTimeline, PROCESS_POLICY_SQL, SavedRead,
        Tables,
        async_inserts::AsyncInserts,
        distributed_regressions::DistributedRegressions,
        distribution_queue::DistributionQueue,
        execution::RecordedExecution,
        execution_pressure::ExecutionPressure,
        failures::Failures,
        mutations::Mutations,
        node_minutes::NodeMinutes,
        node_statements::NodeStatements,
        parameter, parse_utc,
        plan_comparison::PlanComparison,
        query_families::QueryFamilies,
        replicas::Replicas,
        replication_queue::ReplicationQueue,
        running_statements::RunningStatements,
        sending_stops::SendingStops,
        shown::{CHECK_COLUMNS_SQL, CHECK_TABLES_SQL},
        view_events::ViewEvents,
        worker_pool::WorkerPool,
    },
};
use culprit_model::SharedResourceIdentity;
use culprit_read::scripted_trouble::{Moment, ServerTime, Stage};
use serde_json::{Value, json};
use std::time::Duration;

/// The newest release that the reads have numbers for.
const VERSION: &str = "26.8.36.7";
pub(super) const NODE: &str = "clickhouse-1";
const SERVER: &str = "0d0c5c3e-6b1f-4c53-9f0a-6a1f6f0f7a11";
/// Its tables have new UUIDs at each start, and it never starts again here.
const RUN: &str = "c2a7d1f4-0b9e-4d57-8a1c-7e5b3f2d9064";
const DATABASE: &str = "5a7e41a2-2f51-4c43-8a55-0c2d1b7c9e42";
/// How long the node has run when its trouble begins. That's longer than any proof looks at it before.
const UP_BEFORE: Duration = Duration::from_secs(24 * 3_600);
const EVERY: i64 = 30;
/// Four of the runs in a quarter of an hour. A fifth one would open an incident.
const NEARLY: i64 = 8;
pub(super) const FAMILY: &str = "11400714819323198485";
pub(super) const SQL: &str = "SELECT customer_id, sum(total) FROM orders GROUP BY customer_id";
pub(super) const WRITES: &str = "INSERT INTO orders SELECT * FROM input('customer_id UInt64, total Decimal(18, 2)')";
pub(super) const CLIENT: [&str; 3] = ["shop", "checkout", "::ffff:10.0.0.7"];
/// What ClickHouse 26.8 plans if nothing hides the requests of other logins.
const EVERYBODY: &str =
    r#"[{"Plan": {"Node Type": "Expression", "Plans": [{"Node Type": "ReadFromSystemOneBlock"}]}}]"#;

#[derive(Clone, Copy)]
pub(super) enum Wrong {
    /// The statement ends with this error.
    Fails {
        code: u32,
        name: &'static str,
        is_enough: bool,
    },
    /// It's slow, and this counter says why.
    Slow(ClickHousePressureEvent),
    /// These queries of one user have been running for minutes.
    Running(&'static [LongQuery]),
    /// It takes more than twice as long while the trouble lasts. Then it needs 480 seconds of an hour, and else 215.
    Busy,
    /// The whole node is short of this.
    Short(Shortage),
    Tables(OfTables),
    /// Nothing, and this read has the rows of its example.
    Example(&'static SavedRead),
    /// Nothing, but the login may not see what this read needs.
    Denied(&'static SavedRead),
}

/// A query that runs for long.
#[derive(Clone, Copy)]
pub(super) struct LongQuery {
    pub(super) id: &'static str,
    /// It has run for five minutes when the trouble begins, or so much less.
    pub(super) later: Duration,
    pub(super) ends_with_the_trouble: bool,
}

/// One look at the node.
#[derive(Clone, Copy)]
pub(super) struct Look<'a> {
    pub(super) wrong: Wrong,
    pub(super) asked: &'a Statement,
    pub(super) at: Moment,
}

type Answer = fn(&Look) -> Vec<Value>;

/// The statements that this node has rows for, and those around the reads.
const ANSWERS: &[(&str, Answer)] = &[
    (IDENTITY_SQL, identity),
    (IDENTIFY, session),
    (CHECK_TABLES_SQL, |_| vec![json!({ "result": 1 })]),
    (CHECK_COLUMNS_SQL, |_| vec![json!({ "result": 1 })]),
    // Only a scan asks these three. What it says about them isn't what a trouble is about.
    (sql::<Tables>(), |_| vec![]),
    (sql::<Columns>(), |_| vec![]),
    (sql::<LogTimeline>(), |_| vec![]),
    (PROCESS_POLICY_SQL, |_| vec![json!({ "explain": EVERYBODY })]),
    (sql::<Activity>(), running),
    (sql::<NodeMinutes>(), minutes::of_the_node),
    (sql::<WorkerPool>(), minutes::of_the_workers),
    (sql::<NodeStatements>(), minutes::statements_that_ended),
    (sql::<RunningStatements>(), minutes::statements_that_run),
    (sql::<Failures>(), failures),
    (sql::<Mutations>(), tables::mutations),
    (sql::<Replicas>(), tables::replicas),
    (sql::<ReplicationQueue>(), tables::replication_queue),
    (sql::<DistributionQueue>(), tables::distribution_queue),
    (sql::<SendingStops>(), tables::sending_stops),
    (sql::<AsyncInserts>(), tables::async_inserts),
    (sql::<ViewEvents>(), tables::view_events),
    (sql::<DistributedRegressions>(), tables::distributed_regressions),
    (sql::<ExecutionPressure>(), slow_runs),
    // A scan sends the same statement for its workload.
    (sql::<QueryFamilies>(), families),
    (sql::<RecordedExecution>(), execution),
    (PlanComparison::READ.statements[1], plans),
];

const fn sql<R: DeclaredRead>() -> &'static str {
    R::READ.statements[0]
}

/// The rows, or the code of an error. A node has no rows for a read that isn't named above, and it doesn't understand what is
/// no statement of a read.
pub(super) fn answer(look: &Look) -> Result<Vec<Value>, u32> {
    let is_about = |read: &SavedRead| read.read.sent() == look.asked.sql;
    match look.wrong {
        Wrong::Example(read) if is_about(read) => return Ok(example(look, read)),
        Wrong::Denied(read) if is_about(read) => return Err(ACCESS_DENIED),
        _ => {}
    }
    if let Some((_, answer)) = ANSWERS.iter().find(|(sql, _)| *sql == look.asked.sql) {
        return Ok(answer(look));
    }
    let is_declared = reads::SAVED_READS.iter().any(|saved| saved.read.statements.contains(&look.asked.sql.as_str()));
    if is_declared { Ok(vec![]) } else { Err(SYNTAX_ERROR) }
}

/// As this node sends them about the database that it's asked about.
fn example(look: &Look, read: &SavedRead) -> Vec<Value> {
    let mut rows: Vec<Value> = serde_json::from_str(read.example).unwrap();
    for row in &mut rows {
        for (name, here) in [("node", NODE), ("database", look.database())] {
            if let Some(value) = row.get_mut(name) {
                *value = here.into();
            }
        }
    }
    rows
}

fn identity(look: &Look) -> Vec<Value> {
    vec![json!({
        "node": NODE, "version": VERSION, "server_uuid": SERVER, "server_run": RUN, "uptime_s": look.uptime(),
        "database": look.database(), "database_uuid": DATABASE, "observed_at": parameter(look.at.now),
        "timezone": "UTC",
    })]
}

fn session(look: &Look) -> Vec<Value> {
    let (observed_at, uptime) = (parameter(look.at.now), look.uptime());
    vec![json!({ "server": SERVER, "host": NODE, "login": "monitor", "observed_at": observed_at, "uptime_s": uptime })]
}

/// One run of the statement.
pub(super) struct Run {
    pub(super) id: String,
    ended: ServerTime,
    lasted: Duration,
    pub(super) is_in_trouble: bool,
}

impl Run {
    /// When it started and when it ended.
    pub(super) fn us(&self) -> (i64, i64) {
        ((self.ended - self.lasted).timestamp_micros(), self.ended.timestamp_micros())
    }

    pub(super) fn ms(&self) -> u64 {
        self.lasted.as_millis() as u64
    }
}

impl Look<'_> {
    /// The database that the client has named with its statement.
    pub(super) fn database(&self) -> &str {
        self.asked.setting("database")
    }

    fn uptime(&self) -> i64 {
        (self.at.now - (self.at.lasts_from - UP_BEFORE)).num_seconds()
    }

    pub(super) fn time(&self, name: &str) -> ServerTime {
        parse_utc(self.asked.value(name)).unwrap()
    }

    /// The newest first, as the log of the asked time has them.
    pub(super) fn runs(&self) -> impl Iterator<Item = Run> {
        self.runs_between(self.time("since"), self.time("until"))
    }

    pub(super) fn runs_between(&self, since: ServerTime, until: ServerTime) -> impl Iterator<Item = Run> {
        let ended = |number: i64| ServerTime::from_timestamp(number * EVERY, 250_000_000).unwrap();
        let newest = until.timestamp() / EVERY;
        (0..)
            .map(move |back| newest - back)
            .map(move |number| (number, ended(number)))
            .skip_while(move |(_, ended)| *ended >= until)
            .take_while(move |(_, ended)| *ended >= since)
            .map(|(number, ended)| self.run(number, ended))
    }

    fn run(&self, number: i64, ended: ServerTime) -> Run {
        let one_is_enough = matches!(self.wrong, Wrong::Fails { is_enough: true, .. });
        let then = Look { at: Moment { now: ended, ..self.at }, ..*self };
        let is_in_trouble = match then.at.stage() {
            Stage::BelowTheLimit => number % NEARLY == 0 && !one_is_enough,
            Stage::Lasts => true,
            Stage::Over => false,
        };
        let lasted = match self.wrong {
            Wrong::Fails { .. } | Wrong::Short(_) | Wrong::Running(_) | Wrong::Example(_) | Wrong::Denied(_) => {
                Duration::from_millis(120)
            }
            Wrong::Slow(_) => Duration::from_millis(1_800),
            Wrong::Busy if then.at.stage() == Stage::Lasts => Duration::from_millis(4_000),
            Wrong::Busy => Duration::from_millis(1_790),
            Wrong::Tables(of) => then.lasts(of),
        };
        Run { id: format!("7c9e6679-7425-40de-944b-{number:012x}"), ended, lasted, is_in_trouble }
    }

    /// How the log says that a run ended.
    fn outcome(&self, run: &Run) -> (&'static str, u32, &'static str) {
        match self.wrong {
            Wrong::Fails { code, name, .. } if run.is_in_trouble => ("ExceptionWhileProcessing", code, name),
            _ => ("QueryFinish", 0, "OK"),
        }
    }

    fn tables(&self) -> Vec<String> {
        vec![format!("{}.orders", self.database())]
    }
}

/// The queries that have been running for so long, for the poll and for the question about one of them alone.
fn running(look: &Look) -> Vec<Value> {
    let Wrong::Running(queries) = look.wrong else { return vec![] };
    let row = |query: &LongQuery| {
        // Nobody knows how long it usually takes. Then five minutes are too long.
        let elapsed = look.at.now - (look.at.lasts_from + query.later - 5 * MINUTE);
        let is_shown = (look.at.stage() != Stage::Over || !query.ends_with_the_trouble)
            && elapsed.num_microseconds().is_some_and(|elapsed| elapsed > 0)
            && (look.asked.value("focused") == "0" || look.asked.value("request") == query.id);
        let seconds = elapsed.num_seconds();
        is_shown.then(|| {
            json!({
                "node": NODE, "user": CLIENT[0], "query_id": query.id, "database": look.database(),
                "started_us": (look.at.now - elapsed).timestamp_micros(), "elapsed_us": elapsed.num_microseconds(),
                "read_rows": 1_310_720 * seconds, "read_bytes": 20_971_520 * seconds, "written_rows": 0,
                "written_bytes": 0, "memory_bytes": 268_435_456,
                "cpu_us": 3_900_000 * seconds, "slept_us": null, "maintenance": "",
                "application": CLIENT[1], "host": CLIENT[2], "statement": SQL, "statement_complete": 1,
            })
        })
    };
    queries.iter().filter_map(row).collect()
}

fn failures(look: &Look) -> Vec<Value> {
    let runs: Vec<_> = look.runs().collect();
    let count = runs.len();
    let failed: Vec<_> = runs.iter().filter(|run| look.outcome(run).1 != 0).collect();
    let least: usize = look.asked.value("least_failures").parse().unwrap();
    let per_thousand: usize = look.asked.value("per_thousand").parse().unwrap();
    let is_enough = failed.len() >= least && failed.len() * 1_000 >= count * per_thousand;
    let row = |run: &&Run| {
        let ((started, ended), (outcome, code, name)) = (run.us(), look.outcome(run));
        json!({
            "node": NODE, "database": look.database(), "query_id": run.id, "initial_query_id": run.id, "family": FAMILY,
            "started_us": started, "ended_us": ended, "outcome": outcome, "exception_code": code, "exception_name": name,
            "query_duration_ms": run.ms(), "read_rows": 40_960, "read_bytes": 655_360, "written_rows": 0,
            "written_bytes": 0, "memory_usage": 4_194_304, "tables": look.tables(), "total_tables": 1,
            "counted": { "failures": failed.len(), "runs": count }, "kinds": 1, "enough_kinds": usize::from(is_enough),
            "profile": { "SelectedParts": 6 },
        })
    };
    failed.iter().take(look.asked.value("row_limit").parse().unwrap()).map(row).collect()
}

fn slow_runs(look: &Look) -> Vec<Value> {
    let Wrong::Slow(event) = look.wrong else { return vec![] };
    let name = event.native_name();
    // Whoever asks says from when on a counter matters.
    let least = look.asked.value("pressure_events").split(',').position(|one| one == name).unwrap();
    let least: u64 = look.asked.value("pressure_minima").split(',').nth(least).unwrap().parse().unwrap();
    let counted = |run: &Run| if run.is_in_trouble { event.minimum() } else { event.minimum() - 1 };
    let shown = look.runs().filter(|run| counted(run) >= least);
    let row = |run: Run| {
        let (started, ended) = run.us();
        json!({
            "request": {
                "node": NODE, "database": look.database(), "query_id": run.id, "started_us": started, "ended_us": ended,
            },
            "family": FAMILY, "query_duration_ms": run.ms(), "event": name, "value": counted(&run),
        })
    };
    shown.take(look.asked.value("row_limit").parse().unwrap()).map(row).collect()
}

/// All runs are of one statement.
fn families(look: &Look) -> Vec<Value> {
    let runs: Vec<_> = look.runs().collect();
    let [newest, .., oldest] = &runs[..] else { return vec![] };
    let count = runs.len();
    let failed = runs.iter().filter(|run| look.outcome(run).1 != 0).count();
    let elapsed: u64 = runs.iter().map(Run::ms).sum();
    let first: i64 = look.asked.value("first_part").parse().unwrap();
    let in_part = |part: i64| runs.iter().filter(move |run| run.ended.timestamp().div_euclid(300) - first == part);
    let of_each = |of: fn(&Run) -> u64| [0, 1].map(|part| in_part(part).map(of).sum::<u64>());
    let ran = of_each(|_| 1);
    let parts = [ran, of_each(Run::ms), ran.map(|runs| runs * 80_000), [0, 0]].concat();
    let all_parts = [&parts[..], &ran.map(|runs| runs.min(1))].concat();
    let started = |run: &Run| parameter(run.ended - run.lasted);
    // A late replica has to merge what its own statement writes.
    let writes = look.is(OfTables::ReplicaIsLate);
    let (wrote, sql) = if writes { ([5_000, 655_360], WRITES) } else { ([0, 0], SQL) };
    let example = runs.iter().find(|run| look.outcome(run).1 == 0).map(|run| {
        let (started, ended) = run.us();
        let profile = json!({ "SelectedParts": 6 });
        json!([
            run.id,
            started,
            ended,
            run.ms(),
            40_960,
            655_360,
            wrote[0],
            wrote[1],
            4_194_304,
            profile,
            look.tables(),
            CLIENT[0],
            CLIENT[1],
            CLIENT[2],
            null,
        ])
    });
    vec![json!({
        "node": NODE, "family": FAMILY, "executions": count, "failures": failed, "elapsed_ms": elapsed,
        "max_ms": runs.iter().map(Run::ms).max(), "rows_read": 40_960 * count, "bytes_read": 655_360 * count,
        "rows_returned": 100 * (count - failed), "max_memory_bytes": 4_194_304, "cpu_samples": count,
        "total_cpu_us": 80_000 * count, "latency_samples": count - failed,
        "p95_ms": (count > failed).then(|| newest.ms() as f64), "first_started": started(oldest),
        "last_started": started(newest), "stddev_ms": 0.0, "network_send_us": 900 * count,
        "bytes_written": wrote[1] * count, "examples": example.into_iter().collect::<Vec<_>>(), "sample_sql": sql, "sample_complete": 1,
        "population_executions": count, "population_elapsed_ms": elapsed, "population_families": 1,
        "population_parts": all_parts, "parts": parts,
    })]
}

/// The two runs whose plans somebody compares. This node keeps no plans, so their documents are empty.
fn plans(look: &Look) -> Vec<Value> {
    let asked = [["first_id", "first_start", "first_end"], ["second_id", "second_start", "second_end"]];
    let runs = asked.into_iter().filter_map(|names| asked_run(look, names));
    let finished = runs.filter(|run| look.outcome(run).1 == 0);
    let row = |run: Run| {
        let (started, ended) = run.us();
        json!({ "query_id": run.id, "started_us": started, "ended_us": ended, "plan_bytes": 2, "payload": "{}" })
    };
    finished.map(row).collect()
}

/// The run that has this name and these times.
fn asked_run(look: &Look, [id, started, ended]: [&str; 3]) -> Option<Run> {
    let ended = look.time(ended);
    let run = look.run(ended.timestamp() / EVERY, ended);
    (run.id == look.asked.value(id) && ended - run.lasted == look.time(started)).then_some(run)
}

/// The one run that somebody asks about. Another log can name it without its times.
fn execution(look: &Look) -> Vec<Value> {
    let [started, ended] = [["started_from", "started_until"], ["ended_from", "ended_until"]]
        .map(|times| times.map(|name| look.time(name)))
        .map(|[from, until]| from..=until);
    let is_asked = |run: &Run| {
        run.id == look.asked.value("query_id")
            && started.contains(&(run.ended - run.lasted))
            && ended.contains(&run.ended)
    };
    let mut runs = look.runs_between(*ended.start(), *ended.end() + Duration::from_micros(1));
    let Some(run) = runs.find(is_asked) else { return vec![] };
    let ((started, ended), (outcome, code, name)) = (run.us(), look.outcome(&run));
    let cpu_us = if look.is(OfTables::ViewIsSlow) { run.ms() * 900 } else { 76_000 };
    let mut profile = json!({ "SelectedParts": 6, "UserTimeMicroseconds": cpu_us, "SystemTimeMicroseconds": 4_000 });
    if let Wrong::Slow(event) = look.wrong {
        profile[event.native_name()] = event.minimum().into();
    }
    vec![json!({
        "node": NODE, "query_id": run.id, "initial_query_id": run.id, "outcome": outcome, "family": FAMILY,
        "started_us": started, "ended_us": ended, "query_duration_ms": run.ms(), "read_rows": 40_960,
        "read_bytes": 655_360, "written_rows": 0, "written_bytes": 0, "result_rows": if code == 0 { 100 } else { 0 },
        "memory_usage": 4_194_304, "exception_code": code, "exception_name": name, "endpoint": null,
        "tables": look.tables(), "profile": profile, "user": CLIENT[0], "application": CLIENT[1], "host": CLIENT[2],
        "statement": SQL, "statement_complete": 1, "statement_closed": 1,
    })]
}

/// The node itself, whatever database a connection names.
pub(super) fn resource() -> SharedResourceIdentity {
    let nothing = String::new;
    let owner = Identity {
        node: NODE.into(),
        server_uuid: SERVER.into(),
        server_run: None,
        version: VERSION.into(),
        uptime_s: 0,
        database: nothing(),
        database_uuid: nothing(),
        observed_at: nothing(),
        timezone: nothing(),
    };
    owner.node_identity()
}

/// Two reads can send the same statement. Then the node would only ever give the first answer.
#[test]
fn each_statement_has_one_answer() {
    for (at, (sql, _)) in ANSWERS.iter().enumerate() {
        assert!(ANSWERS[..at].iter().all(|(other, _)| other != sql), "a second answer to {sql}");
    }
}
