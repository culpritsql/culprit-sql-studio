//! Every kind of trouble is caused once while the collector runs, and a person reads who is responsible, or that nobody
//! knows it.
//!
//! What every engine can have is caused here. A new kind doesn't compile until [`caused`] has it. Of the kinds that only
//! one engine has, SQL Server's own rows show some. Such a kind is tried with the row that stands beside its declaration.
//! For any other, [`PROVEN`] names its test, or [`WITHOUT_A_PROOF`] says why there is none.
use super::*;
use crate::source_host::tests::startup::{
    first_compile,
    investigation_case::{GENERAL, after_the_counters_of_requests, columns, general},
    parallel_tasks,
    product_read::only_incident,
    scripted_server::{Answers, Reply, RunsOn, SLOW_MS, Script, text, with},
};
use culprit_check_kit::own_conditions::KnownCondition;
use culprit_core::{Observation, facts::EngineFact};
use culprit_mssql::{
    activity::reads::held::memory,
    cleanup::capture::CLEANUP_HORIZON_OBSERVATION_KEY,
    diagnostic_signal::original::MssqlOriginalCondition,
    native_failures::reads::fixture::{database_ring, database_session, error_xml},
    row::Val,
    sources::{LOG_CAPACITY, OPEN_TRANSACTIONS},
    sql_parameter::SqlParameter,
};
use culprit_portable_roster::engine_ids::MSSQL;
use culprit_protocol::{
    DatasetFields,
    derived_diagnosis::responsibility::Responsibility,
    recipes::{SharedTrigger, Trigger},
};
use without_a_proof::WITHOUT_A_PROOF;

mod without_a_proof;

/// The session with the trouble.
const OURS: i64 = 71;
const NEEDS_A_ROLE: &str = "The login doesn't have the right ##MS_ServerStateReader##, which this read needs.";
const NOBODY_KNOWS: &str = "What was recorded doesn't show who or what is responsible.";

/// Of the kinds that only one engine has. The test causes the trouble and reads what a person is told.
const PROVEN: &[(EngineId, &str, fn())] = &[
    (MSSQL, "PageWait", pages::a_crowd_at_one_page_is_one_case_with_every_sample_and_blames_nobody_who_waits),
    (
        MSSQL,
        "PageTaskWait",
        parallel_tasks::a_parallel_request_gets_its_general_answer_its_tasks_and_the_holder_of_their_page,
    ),
    (
        MSSQL,
        "CompilationAdmission",
        first_compile::a_batch_that_was_never_compiled_before_gets_the_answers_of_a_compile_wait,
    ),
    (MSSQL, "ExtendedEvent", an_error_of_the_server_itself_opens_an_incident_with_its_statement),
];

/// A server with the trouble, and what a person reads about it.
struct Caused {
    server: Server,
    /// The trouble shows in the last of them.
    hours: u64,
    title: &'static str,
    who: String,
}

async fn caused(trigger: SharedTrigger) -> Caused {
    let is_responsible = |sql: &str| format!("This statement is responsible.\n\n{sql}");
    match trigger {
        SharedTrigger::LockWait => {
            let mut server = Server::new(SHOP, vec![]);
            let members = vec![runs(OURS, CLOSES_DAYS), waits_for(72, OURS, COUNTS_STOCK)];
            server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
            Caused { server, hours: 1, title: "Lock-wait observation", who: is_responsible(CLOSES_DAYS_MASKED) }
        }
        SharedTrigger::LongRequest => Caused {
            server: polled("SOS_SCHEDULER_YIELD", SLOW_MS),
            hours: 1,
            title: "Long-running request observation",
            who: NOBODY_KNOWS.into(),
        },
        SharedTrigger::ClientWait => Caused {
            server: polled("ASYNC_NETWORK_IO", 40_000),
            hours: 1,
            title: "A request waited for its client to take the rows",
            who: "1 request with the application name app waited because its client didn't take the rows. The connections \
                  came from app_host."
                .into(),
        },
        SharedTrigger::Deadlock => {
            let mut server = Server::new(SHOP, vec![]);
            let party =
                |session, query: Query, row| Party { session, hash: query.hash, sql: query.sql, sent: None, row };
            let parties = vec![party(OURS, SMALLER_ONES[3], "8194443284a0"), party(72, CLOSES_DAYS, "61a06abd401c")];
            let at = clock::now() + chrono::TimeDelta::seconds(20);
            server.deadlocks = Some(vec![ScriptedDeadlock { at, object: "dbo.stock_days", parties }]);
            let who = "These two statements waited for each other, so neither could go on. They belong to Session 71 and \
                       Session 72.";
            Caused { server, hours: 1, title: "Deadlock", who: who.into() }
        }
        SharedTrigger::LoggedFailure => {
            // Five times, the same statement met a row that somebody else had changed.
            let server = with_a_log(|_, _, now| ring_of(5, 3960, now));
            Caused { server, hours: 1, title: "Failure in the server’s log", who: suffered_and_nobody_is_known() }
        }
        SharedTrigger::HeavyStatement => Caused {
            server: with_a_last_hour_of(ran(CLOSES_DAYS.id, 1_000, 3_000_000, 0)).await,
            hours: 4,
            title: "One statement had 83% of all recorded run time in an hour",
            who: is_responsible(CLOSES_DAYS_MASKED),
        },
        SharedTrigger::FailingStatement => Caused {
            server: with_a_last_hour_of(Work { failed: true, ..ran(CLOSES_DAYS.id, 100, 1_000, 0) }).await,
            hours: 4,
            title: "One statement failed in 100 of its 1.1K runs in an hour",
            who: suffered_and_nobody_is_known(),
        },
    }
}

/// How a person sees it.
const CLOSES_DAYS_MASKED: &str = "UPDATE dbo.stock_days SET closed = ? WHERE shop_id = ?";
const FAILURES: &str = "mssql.database-native-failures";

/// Every poll sees one request that waits like this.
fn polled(kind: &'static str, ms: i64) -> Server {
    let wait = Wait { session: OURS, kind, page: "", ms, has_statement: true, owner: Owner::Nobody };
    let mut server = Server::new(SHOP, vec![vec![wait]; 6]);
    server.scripts = vec![
        Script {
            recipe: GENERAL,
            asks: |before, sql| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before),
            answers: general,
        },
        Script {
            recipe: "mssql.current-request-memory",
            asks: |_, sql| sql.contains("AS grant_sql_handle"),
            answers: its_memory,
        },
    ];
    server
}

fn its_memory(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let request = server.found(OURS, now).unwrap();
    let began = columns(&request).into_iter().find(|(name, _)| *name == "request_generation").unwrap().1;
    let grant = with(&memory::fixture::row(), &columns(&request));
    let granted = [
        ("grant_session_id", Val::Int(OURS)),
        ("grant_requested_without_offset", began.clone()),
        ("grant_granted_without_offset", began),
        ("grant_observed_without_offset", text(now.format("%Y-%m-%dT%H:%M:%S%.3f").to_string())),
    ];
    vec![Ok(vec![with(&grant, &granted)])]
}

/// Three hours as they usually are, and one with this too. The server says for every statement how much of the log it wrote.
async fn with_a_last_hour_of(trouble: Work) -> Server {
    let usual = || {
        [ran(CLOSES_DAYS.id, 1_000, 10_000, 0), ran(COUNTS_STOCK.id, 1_000, 600_000, 0)]
            .map(|work| Work { log_bytes: Some(1 << 20), ..work })
            .to_vec()
    };
    let last = usual().into_iter().chain([trouble]).collect();
    let hours = history(3, &[CLOSES_DAYS, COUNTS_STOCK], vec![usual(), usual(), usual(), last]).await;
    let mut server = Server::new(SHOP, vec![]);
    server.edition = ENTERPRISE;
    server.hours = Some(RecordedHours { on_own_server: true, ..hours });
    server
}

/// Its event session has these events in memory.
fn with_a_log(events: Answers) -> Server {
    let mut server = Server::new(SHOP, vec![]);
    server.scripts = vec![
        Script { recipe: FAILURES, asks: |_, sql| sql.contains("has_attention"), answers: event_session },
        Script { recipe: FAILURES, asks: |_, sql| sql.contains("target_xml"), answers: events },
    ];
    server
}

/// It stays the same while the read goes on.
fn event_session(_: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    vec![Ok(vec![with(&database_session(), &[("observed_at", text(in_utc(now)))])])]
}

/// So many times the same error of the same statement.
fn ring_of(times: usize, error: u32, now: DateTime<Utc>) -> Vec<Reply> {
    let statement =
        format!(r#"<action name="sql_text" package="sqlserver"><value>{}</value></action>"#, CLOSES_DAYS.sql);
    let event = error_xml(&in_utc(now), error, 16, false).replace("</event>", &format!("{statement}</event>"));
    let events = event.repeat(times);
    let ring =
        format!(r#"<RingBufferTarget truncated="0" eventCount="{times}" droppedCount="0">{events}</RingBufferTarget>"#);
    let bytes = Val::Int((ring.len() * 2) as i64);
    let target = [("observed_until", text(in_utc(now))), ("target_bytes", bytes), ("target_xml", text(ring))];
    vec![Ok(vec![with(&database_ring(), &target)])]
}

fn in_utc(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn suffered_and_nobody_is_known() -> String {
    format!("{NOBODY_KNOWS}\n\nThis statement waited, failed or was slow.\n\n{CLOSES_DAYS_MASKED}")
}

impl Caused {
    /// In an elastic pool, where the login has rights on its database alone. There only a role shows what a session did
    /// before others waited for it. So the polls name the session, and nobody names its statement.
    fn without_a_role(mut self) -> Self {
        let server = &mut self.server;
        if !server.chains.is_empty() {
            self.who = format!("Session {OURS} kept 1 request waiting.");
        }
        let (started, connected) = (server.since - chrono::TimeDelta::hours(1), Some(server.since));
        server.edition = AZURE;
        server.runs_on = Some(RunsOn { tier: "GeneralPurpose", shows_its_start: false, started, connected });
        if let Some(hours) = &mut server.hours {
            hours.on_own_server = false;
        }
        self
    }

    async fn tells_its_incident(self) {
        let Self { server, hours, title, who } = self;
        let reads_the_log = server.scripts.iter().any(|script| script.recipe == FAILURES);
        let lacks_a_role = server.runs_on.is_some() && !server.chains.is_empty();
        let mut collector = Collector::new(vec![server]).await;
        if reads_the_log {
            collector.also_reads(DatasetFields::NativeFailures);
        }
        works_at_the_end_of(&collector, hours).await;

        let pages = collector.told_about(SHOP, 5).await;
        let incidents = answers(&pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
        assert_eq!(incidents.filter(|answer| answer.title.starts_with(title)).count(), 1, "{title}: {}", list(&pages));
        let printed = printed(&pages);
        let about = &printed[printed.find(title).unwrap()..];
        // The next case, or the history of all of them.
        let ends = (2..9).map(|number| format!("\n\n{number}. ")).chain(["\nRecorded diagnostic history".into()]);
        let about = &about[..ends.filter_map(|end| about.find(&end)).min().unwrap()];
        assert!(about.contains(&who), "nobody reads {who:?} here:\n{about}");
        assert_eq!(printed.contains(NEEDS_A_ROLE), lacks_a_role, "{title}: {printed}");
    }
}

async fn each_is_told(when: fn(u64) -> bool, on: fn(Caused) -> Caused) {
    for trigger in SharedTrigger::ALL {
        let caused = on(caused(*trigger).await);
        if when(caused.hours) {
            caused.tells_its_incident().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn each_trouble_that_every_engine_can_have_opens_an_incident_that_says_who_is_responsible() {
    each_is_told(|hours| hours == 1, |caused| caused).await;
}

/// They take most of the time, so they run beside the others.
#[tokio::test(start_paused = true)]
async fn each_trouble_that_shows_after_hours_opens_an_incident_that_says_who_is_responsible() {
    each_is_told(|hours| hours != 1, |caused| caused).await;
}

/// The role costs an answer what only it shows, and the history of the incident says so.
#[tokio::test(start_paused = true)]
async fn each_trouble_is_told_the_same_in_a_pool_that_shows_most_of_its_server_to_a_role_alone() {
    each_is_told(|hours| hours == 1, Caused::without_a_role).await;
}

#[tokio::test(start_paused = true)]
async fn each_trouble_that_shows_after_hours_is_told_the_same_in_such_a_pool() {
    each_is_told(|hours| hours != 1, Caused::without_a_role).await;
}

/// The server had no memory for the statement. That counts even once.
#[tokio::test(start_paused = true)]
async fn an_error_of_the_server_itself_opens_an_incident_with_its_statement() {
    let server = with_a_log(|_, _, now| ring_of(1, 701, now));
    Caused { server, hours: 1, title: "SQL Server logged error 701", who: suffered_and_nobody_is_known() }
        .tells_its_incident()
        .await;
}

/// A row of SQL Server that opens an incident, and the kind that it shows.
struct ShownByRow {
    kind: MssqlOriginalCondition,
    row: Value,
    read: (SnapshotDataset, &'static str, &'static str),
}

/// Beside the declarations there is an example of each kind, with the row that opens it.
fn shown_by_rows() -> Vec<ShownByRow> {
    let examples = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../engines/mssql/knowledge/src/diagnostic_signal/original/saved.jsonl"
    ));
    let shown = |line| {
        let mut example: Value = serde_json::from_str(line).unwrap();
        let row = example.get_mut("rows")?[0].take();
        // The source and the key in which SQL Server shows such a row.
        let (source, key) = match row["kind"].as_str()? {
            "mssql-cleanup-horizon" => (OPEN_TRANSACTIONS.name, CLEANUP_HORIZON_OBSERVATION_KEY),
            "operational-space" => (LOG_CAPACITY.name, "database"),
            _ => return None,
        };
        let read = (serde_json::from_value(example["dataset"].take()).unwrap(), source, key);
        Some(ShownByRow { kind: serde_json::from_value(example["saved"].take()).unwrap(), row, read })
    };
    examples.lines().filter_map(shown).collect()
}

#[tokio::test(start_paused = true)]
async fn each_row_that_shows_a_trouble_opens_an_incident_that_says_who_is_responsible() {
    each_row_is_told(|reads| reads).await;
}

/// The trouble is there now, whenever the server was started.
#[tokio::test(start_paused = true)]
async fn each_row_opens_its_incident_also_where_the_server_hides_its_start() {
    each_row_is_told(shard::Reads::hiding_the_start).await;
}

async fn each_row_is_told(on: fn(shard::Reads) -> shard::Reads) {
    for ShownByRow { kind, row, read: (dataset, source, key) } in shown_by_rows() {
        let row = row.to_string();
        let shown = move |now: DateTime<Utc>| {
            let now = now.format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
            let fact = serde_json::from_str(&row.replace("2026-01-02T03:04:05", &now)).unwrap();
            Observation::engine_sample(source, key, EngineFact::Mssql(fact))
        };
        let reads = on(shard::Reads::recorded().idle().showing(dataset, Box::new(shown)));
        let mut collector = Collector::of_reads(SHOP, reads).await.polling_every(60);
        collector.also_reads(dataset);
        works(&collector, UNTIL_THE_HOUR_IS_READ).await;

        let pages = collector.told_about(SHOP, 2).await;
        let (answer, case) = only_incident(&pages);
        assert!(answer.title.starts_with(&kind.title().render()), "{}", list(&pages));
        let nobody = match kind.declared().responsible {
            Responsibility::OneOf { unknown, .. } => Some(unknown()),
            Responsibility::Nobody { reason } => Some(reason()),
            Responsibility::Unnamed { missing } => Some(missing()),
            Responsibility::ItsSubject => None,
        };
        let nobody = nobody.map(|nobody| nobody.render());
        let says_so = case.case.confidence.reasons.iter().any(|reason| Some(reason.text()) == nobody.as_deref());
        let is_known = case.case.status != DerivedAttributionStatus::Unestablished;
        assert!(says_so != is_known, "{kind:?} neither names anyone nor says why: {:#?}", case.case);
    }
}

#[test]
fn a_kind_that_only_one_engine_has_is_proven_or_says_why_not() {
    let own = |engine: EngineId| {
        let questions = crate::registry::registration(engine.clone()).unwrap().questions();
        questions.own.iter().flat_map(|kinds| kinds.iter()).map(move |(name, _)| (engine.clone(), *name))
    };
    let roster = culprit_portable_roster::builtin_roster();
    let declared: Vec<_> = roster.engines().flat_map(|engine| own(engine.id())).collect();
    let proven = PROVEN.iter().map(|(engine, kind, _)| (engine.clone(), *kind));
    let shown = shown_by_rows();
    let shown = shown.iter().map(|shown| match shown.kind.declared().trigger {
        Trigger::Own((name, _)) => (MSSQL, name),
        Trigger::Shared(_) => panic!("{:?} belongs to every engine", shown.kind),
    });
    let left_out = WITHOUT_A_PROOF.iter().flat_map(|(engine, why, kinds)| {
        assert!(!why.is_empty());
        kinds.iter().map(|kind| (engine.clone(), *kind))
    });
    let mut known: Vec<_> = proven.chain(shown).chain(left_out).collect();
    for kind in &declared {
        let at = known.iter().position(|one| one == kind);
        known.swap_remove(at.unwrap_or_else(|| panic!("no test causes {kind:?} in a running collector")));
    }
    assert_eq!(known, [], "these are listed twice, or no engine has them");
}
