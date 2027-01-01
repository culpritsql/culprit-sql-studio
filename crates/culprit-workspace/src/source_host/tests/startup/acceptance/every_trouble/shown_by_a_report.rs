//! The troubles that a report of SQL Server shows by itself. Each server is healthy at first, or as bad as it can be
//! without an incident, and healthy again in the end.
use super::*;
use crate::source_host::tests::startup::{
    recorded_reads::{cell, moved},
    scripted_server::{Delivered, Reports, local},
};
use chrono::TimeDelta;
use culprit_collector_host::fleet::enrollment::STANDARD_PERIOD_SECONDS;
use culprit_mssql::{
    activity::reads::held::{
        fixture::details, page_targets::fixture::participant, tempdb::fixture as tasks,
        worker_starvation::fixture as workers,
    },
    capture_recipes::{CaptureRead, DECLARED},
    memory_failures,
    operations::reads::open_transactions,
    plan_cache::reads::{cached_statements::fixture::with_role, statement_plans},
    platform::ENGINE_EDITION_MANAGED_INSTANCE,
    reads::Tried,
    row::replace,
};
use culprit_read::scripted_trouble::{Moment, Stage};

/// Each of the three parts of a trouble has at least one report. So it lasts as long as the slowest read of this kind waits.
fn each(kind: &str) -> Duration {
    let reads = shown_by(kind);
    let is_one = |read: &&CaptureRead| reads.iter().any(|(id, _)| id == read.id);
    let waits = DECLARED.iter().filter(is_one).filter_map(|read| Tried::of(read).repeats.seconds());
    Duration::from_secs(waits.chain([STANDARD_PERIOD_SECONDS]).max().unwrap().into())
}

pub(super) struct Reported {
    kind: &'static str,
    pub(super) server: Server,
    /// The rows of the healthy server in the answer to one statement, and what they are at this moment.
    shows: fn(&str, Vec<NativeRow>, Moment) -> Vec<NativeRow>,
    title: &'static str,
    /// Each of these.
    who: &'static [&'static str],
    /// So many reports show it before it's over.
    pub(super) lasts: u32,
    /// So many quiet reports it takes until its incident ends.
    quiet: u32,
}

/// One test for each kind. So each is right or wrong by itself, and they run beside each other. A new kind needs one entry
/// here and nothing else.
macro_rules! each_alone {
    [$(($test:ident, $reported:expr)),+ $(,)?] => {
        $(
            #[tokio::test(start_paused = true)]
            async fn $test() {
                $reported.reaches_a_person().await;
            }
        )+

        const ALL: &[fn() -> Reported] = &[$(|| $reported),+];
    };
}

each_alone![
    // Only Azure keeps a list of these events. It has the time of each on the server's own clock, and it keeps them.
    (out_of_memory, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENGINE_EDITION_MANAGED_INSTANCE;
        Reported {
            kind: "OutOfMemory",
            server: server.watched_as_a_whole(),
            shows: |sql, rows, at| {
                if !sql.contains(memory_failures::NATIVE_OBJECT) || at.stage() == Stage::BelowTheLimit {
                    return rows;
                }
                let failed = (at.lasts_from + TimeDelta::hours(2)).format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
                let changes = [
                    ("event_time", text(failed)),
                    ("oom_cause", Val::Int(2)),
                    ("oom_cause_desc", text("MEMORY_LOW")),
                    ("committed_memory_target_mb", Val::Int(8_192)),
                    ("committed_memory_mb", Val::Int(8_190)),
                ];
                vec![replace(&memory_failures::reads::fixture::row(), &changes)]
            },
            title: "SQL Server ran out of memory",
            who: &[
                "A limit of the service is responsible: committed_memory_target_mb. It was 8192 MB at that time. 8190 MB \
                    of it was in use.",
            ],
            lasts: 1,
            quiet: 1,
        }
    }),
    // The copy of this server stops, and the one of the other server goes on.
    (suspended_movement, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENTERPRISE;
        Reported {
            kind: "MovementSuspended",
            server,
            shows: |_, rows, at| {
                let stopped = [
                    ("is_suspended", Val::Int(1)),
                    ("suspend_reason", Val::Int(2)),
                    ("native_suspend_reason", text("SUSPEND_FROM_REDO")),
                ];
                let is_it = |row: &NativeRow| {
                    at.stage() == Stage::Lasts
                        && cell(row, "is_suspended").is_some()
                        && cell(row, "is_local") == Some(&Val::Int(1))
                };
                rows.into_iter().map(|row| if is_it(&row) { replace(&row, &stopped) } else { row }).collect()
            },
            title: "Data movement is suspended on local availability replica",
            who: &["Maintenance is responsible: SUSPEND_FROM_REDO"],
            lasts: 1,
            quiet: 1,
        }
    }),
    // At first one page is listed that somebody has restored. Then there is one that is still damaged, although nobody has met
    // it for three months.
    (damaged_pages, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENTERPRISE;
        Reported {
            kind: "DamagedPages",
            server,
            shows: |_, rows, at| {
                let met = (at.lasts_from - TimeDelta::days(90)).format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
                let page = format!(
                    r#"[{{"file_id":1,"page_id":118,"event_type":2,"minutes_ago":129600,"last_reported":"{met}"}}]"#
                );
                let listed = match at.stage() {
                    Stage::Lasts => {
                        [("count", Val::Int(1)), ("last_native_at", text(met)), ("pages", text(page))].to_vec()
                    }
                    Stage::BelowTheLimit | Stage::Over => vec![("retained_rows", Val::Int(1))],
                };
                let is_it = |row: &NativeRow| cell(row, "table_is_full").is_some();
                rows.into_iter().map(|row| if is_it(&row) { replace(&row, &listed) } else { row }).collect()
            },
            title: "shop has damaged pages",
            who: &[
                "Damaged pages come from the storage, the memory or the operating system. No session and no statement is \
                    responsible for them.",
            ],
            lasts: 1,
            quiet: 1,
        }
    }),
    (cleanup_boundary, a_transaction_stays_open()),
    (cleanup_boundary_on_azure, on_azure(a_transaction_stays_open())),
    (cleanup_boundary_where_the_start_is_hidden, where_the_start_is_hidden(a_transaction_stays_open())),
    // One report is enough. The first of the two tasks of session 42 takes the last page that it needs for a gibibyte.
    (temporary_space, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENTERPRISE;
        let script = |asks, answers| Script { recipe: "mssql.statement-definitions", asks, answers };
        server.scripts = vec![
            script(|_, sql| sql.contains("AS ran_at_place"), |_, _, _| vec![Ok(vec![])]),
            script(
                |_, sql| sql.contains("b.ordinal AS place"),
                |_, _, _| vec![Ok(vec![with_role(&statement_plans::fixture::row(0), true)])],
            ),
        ];
        Reported {
            kind: "TemporarySpace",
            server,
            shows: |_, mut rows, at| {
                let pages = match at.stage() {
                    Stage::BelowTheLimit => A_GIBIBYTE - 1,
                    Stage::Lasts => A_GIBIBYTE,
                    Stage::Over => return rows,
                };
                if let Some(task) = rows.first_mut().filter(|row| cell(row, "user_allocated_pages").is_some()) {
                    *task = replace(task, &[("user_allocated_pages", Val::Int(pages))]);
                }
                rows
            },
            title: "A task held a lot of space in tempdb",
            who: &["Session 42"],
            lasts: 1,
            quiet: 1,
        }
    }),
    // Only the reports of a whole server show this queue. They count who waits at each scheduler and don't know for how
    // long, so five tasks open it if the next report finds as many. Session 42 has a worker.
    (worker_queue, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENTERPRISE;
        server.scripts = vec![Script {
            recipe: "mssql.worker-starvation",
            asks: |_, sql| sql.contains("worker_row_kind"),
            answers: |server, _, now| {
                let task = server.row(&moved(&workers::row(server.edition), now), now);
                workers::batch(&task).map(Ok).into()
            },
        }];
        Reported {
            kind: "WorkerQueue",
            server: server.watched_as_a_whole(),
            shows: |_, mut rows, at| {
                let waiting = match at.stage() {
                    Stage::BelowTheLimit => 4,
                    Stage::Lasts => 5,
                    Stage::Over => return rows,
                };
                // One statement counts them for each scheduler, and the check of the load for all of them.
                for column in ["work_queue_count", "worker_queue"] {
                    if let Some(row) = rows.iter_mut().find(|row| cell(row, column).is_some()) {
                        *row = replace(row, &[(column, Val::Int(waiting))]);
                    }
                }
                rows
            },
            title: "Which observed work held workers",
            who: &["Session 42"],
            lasts: 2,
            // A wait can come back within fifteen minutes.
            quiet: 4,
        }
    }),
    // Only the reports of a whole server show its jobs. This one ran an hour ago, then it fails once, and its next run goes
    // well again.
    (agent_job_failed, {
        let mut server = Server::new(SHOP, vec![]);
        server.edition = ENTERPRISE;
        Reported {
            kind: "AgentJobFailed",
            server: server.watched_as_a_whole(),
            shows: |sql, rows, at| {
                if sql.contains("h.run_status,h.run_date") {
                    return its_runs(&rows[0], at);
                }
                let is_a_job = |row: &NativeRow| cell(row, "start_step_id").is_some();
                rows.into_iter()
                    .map(|row| if is_a_job(&row) { replace(&row, &[("name", text(JOB))]) } else { row })
                    .collect()
            },
            title: "SQL Server Agent job nightly-report failed in history record 1004.",
            who: &["Job nightly-report is responsible."],
            lasts: 1,
            quiet: 1,
        }
    }),
];

/// The reads that show this kind, each with whether it is approved.
fn shown_by(kind: &str) -> Vec<(String, bool)> {
    let declared = registry::declared(&MSSQL).unwrap();
    let questions = registry::registration(MSSQL).unwrap().questions();
    let shows = questions.opening_reads();
    let is_shown_by = |read: &str| shows.get(read).is_some_and(|kinds| kinds.contains(kind));
    let reads = declared.recipes.iter().filter(|recipe| is_shown_by(&recipe.id));
    reads.map(|recipe| (recipe.id.to_string(), !matches!(recipe.admission, RecipeAdmission::Unqualified))).collect()
}

/// Whether one of them is approved. The other kinds wait for that, and `WITHOUT_A_PROOF` has them.
fn can_be_seen(kind: &str) -> bool {
    shown_by(kind).iter().any(|(_, is_approved)| *is_approved)
}

/// Some have a proof for each platform.
pub(super) fn kinds() -> BTreeSet<&'static str> {
    ALL.iter().map(|reported| reported().kind).filter(|kind| can_be_seen(kind)).collect()
}

const HOLDS_CLEANUP: &str =
    "Tempdb question: which native contributors are visible alongside this recorded cleanup boundary?";
pub(super) const TASK_SPACE: &str = "mssql.task-space";
/// The schedule has this read too. Only the answer to the question says when it looked at the tasks.
const ITS_QUESTION_WAS_ANSWERED: &str = "Task observation: ";
/// So many pages of 8 KB.
const A_GIBIBYTE: i64 = (1 << 30) / 8_192;
const FILLS_TEMPDB: &str = "SELECT value FROM dbo.orders WHERE id=42";

/// Session 42 has begun a transaction half an hour ago, and still hasn't ended it.
pub(super) fn a_transaction_stays_open() -> Reported {
    Reported {
        kind: "CleanupBoundary",
        server: with_an_open_transaction(),
        shows: |sql, rows, at| open_for_half_an_hour(sql, rows, at, AHEAD_OF_UTC),
        title: HOLDS_CLEANUP,
        who: &["Session 42 keeps the server from cleaning up.", ITS_QUESTION_WAS_ANSWERED],
        lasts: 1,
        quiet: 1,
    }
}

/// There the database is a copy of its own on a node, and what the request holds belongs to that copy.
fn on_azure(mut reported: Reported) -> Reported {
    reported.server.edition = AZURE;
    reported
}

/// There nobody may see when the server was started. The trouble is there now, whenever that was.
pub(super) fn where_the_start_is_hidden(reported: Reported) -> Reported {
    let mut reported = on_azure(reported);
    reported.server.runs_on = Some(RunsOn::a_pool(reported.server.since, true));
    Reported { shows: |sql, rows, at| open_for_half_an_hour(sql, rows, at, 0), ..reported }
}

/// So many hours is the clock of a server ahead. In Azure SQL Database it is UTC if a test says who runs the database.
const AHEAD_OF_UTC: i64 = 2;

/// The collector asks what else this session has in tempdb. Its task has almost a gibibyte.
fn with_an_open_transaction() -> Server {
    let mut server = Server::new(SHOP, vec![]);
    server.edition = ENTERPRISE;
    let script = |asks, answers| Script { recipe: TASK_SPACE, asks, answers };
    server.scripts = vec![
        script(
            |_, sql| sql.contains("sys.dm_db_task_space_usage"),
            |server, _, now| vec![Ok(vec![its_task(server, now, A_GIBIBYTE - 1)])],
        ),
        script(
            |before, sql| is_of_the_tasks(before) && sql.contains("AS checked_session_id"),
            |server, _, now| vec![Ok(vec![participant(0, &its_task(server, now, 0))])],
        ),
        script(
            |before, sql| is_of_the_tasks(before) && sql.contains("sys.dm_exec_sql_text("),
            |_, _, _| vec![Ok(vec![details(0, FILLS_TEMPDB)])],
        ),
    ];
    server
}

fn open_for_half_an_hour(sql: &str, rows: Vec<NativeRow>, at: Moment, ahead: i64) -> Vec<NativeRow> {
    if sql != open_transactions::OLDEST {
        return rows;
    }
    if at.stage() == Stage::Over {
        return vec![];
    }
    let began = local(at.lasts_from - TimeDelta::minutes(30), ahead);
    let own = [("transaction_generation", text(began)), ("program_name", text("nightly-report"))];
    vec![replace(&open_transactions::fixture::row(), &own)]
}

/// Whether the read of the tasks has sent this statement.
fn is_of_the_tasks(sql: &str) -> bool {
    ["sys.dm_db_task_space_usage", "AS checked_session_id", "sys.dm_exec_sql_text("]
        .iter()
        .any(|part| sql.contains(part))
}

/// The only task of session 42 has so many pages of tempdb.
fn its_task(server: &Server, now: DateTime<Utc>, pages: i64) -> NativeRow {
    let of_tempdb = [
        ("user_allocated_pages", Val::Int(pages)),
        ("internal_allocated_pages", Val::Int(0)),
        ("internal_deallocated_pages", Val::Int(0)),
    ];
    // The checks after it compare with what the server says about the session.
    server.row(&moved(&replace(&tasks::task(0), &of_tempdb), now), now)
}

const JOB: &str = "nightly-report";

/// The records of its runs in the order of the statement: its last failure with the step before it, how it ended last, and
/// then the newest ones. Each run has a record of its only step and then one of its own, on the server's local clock.
fn its_runs(recorded: &NativeRow, at: Moment) -> Vec<NativeRow> {
    let runs = [
        (at.lasts_from - TimeDelta::hours(1), true),
        (at.lasts_from + TimeDelta::seconds(10), false),
        (at.over_from + TimeDelta::seconds(10), true),
    ];
    let ran: Vec<_> = (1_i64..).zip(runs).filter(|(_, (began, _))| *began <= at.now).collect();
    let all = Val::Int(2 * ran.len() as i64);
    let place = |number: i64, went_well: bool, is_the_run: bool| match (went_well, is_the_run) {
        (false, _) => 0,
        (true, true) if number == ran.last().unwrap().0 => 1,
        _ => 3,
    };
    let of_a_run = |&(number, (began, went_well)): &(i64, (DateTime<Utc>, bool))| {
        [false, true].map(|is_the_run| {
            let id = 1_000 + 2 * number - i64::from(!is_the_run);
            let clock = |form: &str| {
                let local = local(began, AHEAD_OF_UTC).parse::<chrono::NaiveDateTime>().unwrap();
                Val::Int(local.format(form).to_string().parse().unwrap())
            };
            // Only the record of the step has the error of its statement.
            let (message, severity) = if went_well || is_the_run { (0, 0) } else { (208, 16) };
            let changes = [
                ("instance_id", Val::Int(id)),
                ("record_before", if id > 1_001 { Val::Int(id - 1) } else { Val::Null }),
                ("all_rows", all.clone()),
                ("step_id", Val::Int(i64::from(!is_the_run))),
                ("step_name", text(if is_the_run { "(Job outcome)" } else { "write the report" })),
                ("run_status", Val::Int(went_well.into())),
                ("run_date", clock("%Y%m%d")),
                ("run_time", clock("%H%M%S")),
                ("run_duration", Val::Int(3)),
                ("sql_message_id", Val::Int(message)),
                ("sql_severity", Val::Int(severity)),
                ("server", text("db-1")),
            ];
            ((place(number, went_well, is_the_run), -id), replace(recorded, &changes))
        })
    };
    let mut records: Vec<_> = ran.iter().flat_map(of_a_run).collect();
    records.sort_by_key(|(order, _)| *order);
    records.into_iter().map(|(_, row)| row).collect()
}

impl Reported {
    /// How long each part of it lasts.
    pub(super) fn each(&self) -> Duration {
        each(self.kind)
    }

    /// When it began and when it's over, for a collector that starts now.
    fn moments(&self, start: DateTime<Utc>) -> impl Fn(DateTime<Utc>) -> Moment + use<> {
        let each = self.each();
        let over_from = start + each * (1 + self.lasts);
        move |now| Moment { now, lasts_from: start + each, over_from }
    }

    /// The collector works until its incident has ended.
    pub(super) async fn collected(self) -> (Collector, Log) {
        let (at, each) = (self.moments(clock::now()), self.each());
        let Self { mut server, shows, lasts, quiet, .. } = self;
        let reports: Reports = Box::new(move |sql, rows, now| shows(sql, rows, at(now)));
        server.reports = Some(reports);
        let collector = Collector::new(vec![server.on_the_standard_schedule()]).await;
        collector.has_the_schedule_of_a_user();
        // The poll of a whole server isn't on the schedule yet, but these reports are.
        let log = Log::with_all_incomplete(|_| true);
        works_with(&collector, (each * (1 + lasts + quiet)).as_secs(), &log).await;
        (collector, log)
    }

    async fn reaches_a_person(self) {
        let kind = self.kind;
        if !can_be_seen(kind) {
            let waits = WITHOUT_A_PROOF.iter().any(|(engine, _, kinds)| *engine == MSSQL && kinds.contains(&kind));
            assert!(waits, "nobody can see {kind}, and nobody says why");
            let reads: Vec<_> = shown_by(kind).into_iter().map(|(read, _)| read).collect();
            return proves_nothing(kind, &format!("waits for the approval of {}", reads.join(" or ")));
        }
        let questions: BTreeSet<_> = self.server.scripts.iter().map(|script| script.recipe).collect();
        let (title, who, each, start) = (self.title, self.who, self.each(), clock::now());
        let at = self.moments(start);
        let (collector, log) = self.collected().await;

        let pages = collector.told_about(SHOP, 5).await;
        let mut problems = log.0.all_incomplete();
        // Other reads would add to this trouble, so they wait for its end.
        problems.retain(|problem| kind != "WorkerQueue" || !problem.contains(r#"metric: Some("worker_queue")"#));
        problems.extend(what_is_wrong(&pages, title, &who.iter().map(|who| who.to_string()).collect::<Vec<_>>()));
        // An answer that comes later says nothing about it.
        let asked = collector.servers.lock().unwrap()[SHOP].investigated.clone();
        let in_time =
            |question: &&str| asked.iter().any(|(recipe, now)| recipe == question && *now < at(*now).over_from);
        let since_it_began = |now: DateTime<Utc>| (now - at(now).lasts_from).num_seconds();
        let late = questions.iter().filter(|question| !in_time(question));
        problems.extend(late.map(|question| {
            let asked = asked.iter().filter(|(recipe, _)| recipe == question);
            let seconds = asked.map(|(_, now)| since_it_began(*now)).collect::<Vec<_>>();
            format!("nobody asked {question} while it lasted, only so many seconds after it began: {seconds:?}")
        }));
        let incidents = answers(&pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
        problems.extend(
            incidents
                .filter(|told| !told.title.starts_with(title))
                .map(|told| format!("it also opened {}", told.title)),
        );
        if let Some(answer) = answers(&pages).into_iter().find(|answer| answer.title.starts_with(title))
            && answer.seen_from.datetime() < start + each
        {
            problems.push("it opened before its limit was passed".into());
        }
        assert!(problems.is_empty(), "{}", problems.join("\n\n"));
    }
}

/// Five tasks begin to wait for a worker right after the check before a read, which still finds nobody. A queue that is
/// already there stops the read instead.
fn a_queue_after_the_check(sql: &str, rows: Vec<NativeRow>, at: Moment) -> Vec<NativeRow> {
    let waiting = if at.stage() == Stage::Lasts { 5 } else { 0 };
    // The database counts everybody in one row, and the server counts them at each scheduler.
    let column = if sql.contains("@pending") { "unattributed_count" } else { "work_queue_count" };
    let counts = |row: &NativeRow| cell(row, column).is_some();
    rows.into_iter().map(|row| if counts(&row) { replace(&row, &[(column, Val::Int(waiting))]) } else { row }).collect()
}

#[tokio::test(start_paused = true)]
async fn a_queue_for_workers_that_a_database_and_its_server_report_is_one_incident_of_the_server() {
    const WHOLE: &str = "server";
    let (start, each) = (clock::now(), each("WorkerQueue"));
    let at = move |now| Moment { now, lasts_from: start + each, over_from: start + each * 3 };
    let watched = |mut server: Server| {
        let reports: Reports = Box::new(move |sql, rows, now| a_queue_after_the_check(sql, rows, at(now)));
        server.reports = Some(reports);
        server.scripts = vec![Script {
            recipe: "mssql.worker-starvation",
            asks: |_, sql| sql.contains("worker_row_kind"),
            answers: |server, _, _| workers::batch(&workers::row(server.edition)).map(Ok).into(),
        }];
        server.on_the_standard_schedule()
    };
    let mut shop = Server::new(SHOP, vec![]);
    shop.edition = ENTERPRISE;
    let whole = Server::new(WHOLE, vec![]).watched_as_the_server_of(&shop);
    let collector = Collector::new(vec![watched(shop), watched(whole)]).await;
    let log = Log::with_all_incomplete(|_| true);
    works_with(&collector, (each * 4).as_secs(), &log).await;

    let queues = |delivered: &Delivered| -> BTreeSet<String> {
        let queues = delivered.incidents.iter().filter(|row| string(row, "Title").starts_with("Which observed work"));
        queues.map(|row| string(row, "ConnectionAlias").to_owned()).collect()
    };
    assert_eq!(queues(&collector.delivered().await), BTreeSet::from([WHOLE.to_owned()]));
}
