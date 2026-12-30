//! Every read of the table on a real server, once. A statement that the server can't run fails here in every live job, so
//! neither a new read nor a changed one needs a live test of its own to show that its SQL works.
mod on_a_copy;

use super::{
    super::telemetry_routes::{
        recorded::{Statements, answered_on, sources, statements_for, statements_for_everybody},
        scheduled::capture,
    },
    questions::{ThisServer, question, this_server},
    *,
};
use chrono::{TimeDelta, Utc};
use culprit_model::{
    Error, ErrorCode, SourceState, StateSourceCoverage,
    coverage::MissingRight,
    error::{DatabaseCode, DatabaseFailure, ErrorDetail, FailureClass, SourceRefusal},
    error_detail::OutboxProblem,
};
use culprit_mssql::{activity::session_context::MssqlRequestExecution, rights::Platform, sql_parameter::SqlParameter};
use culprit_mssql_provider::{
    capture_recipes::DECLARED,
    native_test_support::{
        Handles, HeldRights, HeldRow, LoginChange, ON_ITS_DATABASE, OwnedSourceFixture, Refused, a_table, ask,
        declared_types, finish_case, leave_a_failure, refused_text, release_and_database, scripted::recorded::Sent,
    },
};
use culprit_protocol::{SourceShutdown, declared_reads::OnStandby};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
    time::{Duration, Instant},
};

/// The live jobs have only a few minutes for everything. SQL Server 2022 has the most to answer: about 40 seconds for both
/// tests, and on a slow machine nearly a minute. A limit close to that would fail with the machine and not with a read.
const FOR_THE_STATEMENTS: Duration = Duration::from_secs(40);
const FOR_THE_READS: Duration = Duration::from_secs(60);
/// How many statements the server gets at the same time.
const AT_ONCE: usize = 4;

/// What this server can't answer: a part of the statement, the number of the error that it has for it, and the reason. What
/// only Azure answers needs no line here, because the declaration of its read says so.
const NEEDS_MORE: [Excused; 0] = [];
type Excused = (&'static str, u32, &'static str);

/// The releases for which a line is true.
type Releases = RangeInclusive<i64>;
const EVERY: Releases = 14..=17;
const BEFORE_SQL_SERVER_2022: Releases = 14..=15;

/// The sources of a read that have nothing on the server of the live jobs, and why.
const NOT_HERE: [(&str, &[&str], Releases, &str); 3] = [
    (
        "mssql.operational",
        &[
            "suspect_pages",
            "memory grants",
            "worker queue",
            "compilation queue",
            "open transactions",
            "configured-log-rates",
        ],
        EVERY,
        "only a database in Azure is asked for them in this way",
    ),
    ("mssql.shared-operational", &["tempdb metadata memory"], BEFORE_SQL_SERVER_2022, "SQL Server 2022 has it first"),
    (
        "mssql.change-feed",
        &["change feed scan sessions", "change feed processing errors"],
        BEFORE_SQL_SERVER_2022,
        "SQL Server 2022 has a change feed first",
    ),
];

/// The reads whose question starts from something that this case doesn't have, and who asks the whole question instead: a
/// live test, or only the trial of what a read costs. The server still gets the text of each one, in the test of the
/// statements.
const NOT_ASKED: [(&str, Releases, &str); 13] = [
    ("mssql.columnstore-rowgroups", EVERY, "no table has a columnstore index. The test in rowgroups.rs makes one"),
    ("mssql.focused-compiler-admission", EVERY, "no request waits to compile. Only the trial of the costs has one"),
    ("mssql.focused-page-task-holders", EVERY, "no request waits for a page. The test in holders.rs has one"),
    ("mssql.focused-page-wait", EVERY, "no request waits for a page. The test in page_wait.rs has one"),
    ("mssql.focused-page-wait-writers", EVERY, "no request waits for a page. The test in writers.rs has one"),
    (
        "mssql.focused-request-memory",
        EVERY,
        "no request has memory for its query. The test in request_memory.rs has one",
    ),
    (
        "mssql.focused-shared-compiler-admission",
        EVERY,
        "no request waits to compile. Only the trial of the costs has one",
    ),
    (
        "mssql.focused-shared-tempdb-page-wait",
        EVERY,
        "no request waits for a page of tempdb. Only the trial of the costs has one",
    ),
    ("mssql.full-text-populations", EVERY, "no table has a full-text index. The tests in full_text.rs make one"),
    (HISTORY, EVERY, "Query Store has no hour of yesterday. The test in history.rs has a finished minute"),
    (
        "mssql.readable-secondary-recovery",
        EVERY,
        "no secondary. Workspace's test native_mssql_readable_secondary.rs has one",
    ),
    ("mssql.table-memory", EVERY, "nobody chose a table. The test in table_memory.rs does"),
    (
        "mssql.worker-starvation",
        EVERY,
        "no task waits for a worker. Workspace's test native_worker_starvation.rs has some",
    ),
];

/// This case leaves something for them to find, on every release that can show it.
const FINDS_ROWS: [(&str, Releases); 6] = [
    ("mssql.activity", EVERY),
    ("mssql.blocking", EVERY),
    ("mssql.current-request-work", EVERY),
    ("mssql.native-failures", EVERY),
    // SQL Server 2019 is the first that keeps the last actual plan of a statement.
    ("mssql.retained-plans", 15..=17),
    ("mssql.statement-definitions", EVERY),
];

/// It's asked about yesterday, because the server of the live jobs is always younger. Its last hour is there only in a run
/// that passes a full hour, so the test would find something else in that run than in all the others.
const HISTORY: &str = "mssql.query-history";

/// Its question is about a request that a poll saw after it had run for long, so the others come first.
const ASKED_LAST: &str = "mssql.statement-definitions";

/// A few statements refuse to run in another database than the one that their read was asked about. The counters of an index
/// end with an error for the number of a database or of a table that isn't there. The first index of a table and its first
/// part always are.
fn in_this_database(sent: &Sent, [database, table]: [i64; 2]) -> Sent {
    let recorded = format!("database_id<>{} THROW", culprit_mssql::reads::RECORDED_DATABASE);
    let mut here = sent.clone();
    here.sql = sent.sql.replace(&recorded, &format!("database_id<>{database} THROW"));
    for at in 0..sent.parameters.len() {
        if sent.sql.contains(&format!("sys.dm_db_index_operational_stats(@P{},", at + 1)) {
            here.parameters[at..at + 4].clone_from_slice(&[database, table, 1, 1].map(SqlParameter::Integer));
        }
    }
    here
}

/// A server ends a statement that asks it about a handle of a kind or a length that it never made, and a recording has such
/// ones. So the statement gets real ones. It also gets those of a text that is gone, because between a poll and a question
/// about it a plan can leave the cache, and then the rest of the answer must still come.
fn with_real_handles(sent: Sent, handles: &[Handles]) -> Vec<(Sent, &'static str)> {
    let real: Vec<_> = handles.iter().filter_map(|real| Some((real.put_into(&sent)?, real.of))).collect();
    if real.is_empty() { vec![(sent, "no text")] } else { real }
}

/// The values come from recordings, so most answers have no rows. That the server takes the statement and all its columns is
/// what counts. Which columns there are is what the server says itself.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn a_real_server_answers_every_statement_of_every_read() {
    let started = Instant::now();
    let fixture = OwnedSourceFixture::open("culprit-every-statement").await.expect("the owned SQL Server");
    let provider = fixture.provider();
    let [release, database] = release_and_database(&provider).await.unwrap();
    let handles = Handles::of(&fixture).await.unwrap();
    let table = a_table(&fixture).await.unwrap();
    // A question that the server refuses is among the statements too, and fails there.
    let columns = async |question: &Sent| ask(&provider, question).await.ok()?.pop();
    let Statements { sent, mut wrong } = statements_for(release, columns).await;
    let prepared = started.elapsed();
    let statements = sent.iter().flat_map(|(sent, reads)| {
        let texts = with_real_handles(in_this_database(sent, [database, table]), &handles);
        texts.into_iter().map(move |(sent, of)| (sent, of, reads))
    });
    let statements: Vec<_> = statements.collect();
    let answers =
        stream::iter(&statements).map(|(sent, ..)| ask(&provider, sent)).buffered(AT_ONCE).collect::<Vec<_>>();
    let mut needed = BTreeSet::new();
    for ((sent, of, reads), answer) in statements.iter().zip(answers.await) {
        let Err(error) = answer else { continue };
        match excused(&NEEDS_MORE, &sent.sql, &error) {
            Some(part) => _ = needed.insert(part),
            None => wrong.push(format!(
                "{reads:?} can't ask this about {of}: {error:?}\n{}\nwith {:?}",
                sent.sql, sent.parameters
            )),
        }
    }
    println!(
        "release {release} answered {} statements in {:.1} s, {:.1} s of them for the recordings",
        statements.len(),
        started.elapsed().as_secs_f32(),
        prepared.as_secs_f32(),
    );
    assert!(!statements.is_empty() && wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    for (part, _, why) in NEEDS_MORE {
        assert!(needed.contains(part), "this server answers it now, so the reason is wrong: {part}: {why}");
    }
    assert!(started.elapsed() < FOR_THE_STATEMENTS, "the live jobs have no more time for it");
}

/// The newest release that a live job has. Azure understands at least as much.
const NEWEST: i64 = *EVERY.end();

/// The names that no SQL Server knows because only Azure has them, and why. The server names only the first unknown one of a
/// text, so nobody checks the names behind it. Any other name that it doesn't know is a mistake.
const ONLY_IN_AZURE: [(&str, &str); 10] = [
    ("sys.dm_user_db_resource_governance", "a database there has limits of its own"),
    ("sys.dm_db_resource_stats", "a database there has limits of its own"),
    ("sys.database_service_objectives", "a database there has a service tier"),
    ("sys.dm_elastic_pool_resource_stats", "only databases there share a pool"),
    ("master.sys.server_resource_stats", "only a Managed Instance has it"),
    ("sys.dm_hs_database_log_rate", "only Hyperscale has page servers that slow the log down"),
    ("sys.dm_db_wait_stats", "on a server of its own the waits belong to the whole server"),
    ("sys.dm_xe_database_sessions", "only a database there has event sessions of its own"),
    ("sys.database_event_sessions", "only a database there has event sessions of its own"),
    ("compaction_attempt_count", "only there the server compacts an index by itself"),
];

/// The server has read such a text, but can't say which columns come back: it has several answers, or puts a statement
/// together itself.
const HAS_NO_FAULT: [i64; 2] = [11_509, 11_513];

/// The server describes no text that fills a temp table and then reads from it.
const FILLS_A_TEMP_TABLE: i64 = 11_525;

/// The name that the server doesn't know, if that is all that it has against a text.
fn unknown_name(refused: &Refused) -> Option<&str> {
    const COLUMN: i64 = 207;
    const OBJECT: i64 = 208;
    let is_about_a_name = [COLUMN, OBJECT].contains(&refused.number);
    is_about_a_name.then(|| refused.message.split('\'').nth(1)).flatten()
}

/// What the server has against a statement. It only reads the text. One that it can't describe because of a temp table really
/// runs, with the values of its recording, and then `has_run` too.
async fn fault(provider: &MssqlProvider, sent: &Sent) -> (Option<Refused>, bool) {
    let refused = refused_text(provider, &sent.sql, &declared_types(&sent.parameters)).await.unwrap();
    if refused.as_ref().is_none_or(|refused| refused.number != FILLS_A_TEMP_TABLE) {
        return (refused, false);
    }
    let error = ask(provider, sent).await.err();
    let failed = error.map(|error| {
        let code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
        let number = if let Some(DatabaseCode::Number(number)) = code { number.into() } else { 0 };
        Refused { number, message: format!("it failed when it ran: {error:?}") }
    });
    (failed, true)
}

/// No live job has what only Azure answers. The newest SQL Server can still read these texts, and finds a word in the wrong
/// place or a name that is misspelled.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn the_newest_server_can_read_the_text_of_every_declared_statement() {
    let fixture = OwnedSourceFixture::open("culprit-every-text").await.expect("the owned SQL Server");
    let provider = fixture.provider();
    let [release, _] = release_and_database(&provider).await.unwrap();
    if release != NEWEST {
        println!("release {release} doesn't know every word that Azure knows, so only release {NEWEST} is asked");
        return;
    }
    let filled = "SELECT /* culprit */ 1/(database_id-database_id) AS number INTO #culprit_mistake FROM sys.databases; \
                  SELECT number FROM #culprit_mistake WHERE number=@P1";
    let mistakes = [
        ("SELECT /* culprit */ name FROM WHERE name=@P1", 156, None, false),
        ("SELECT /* culprit */ name FROM sys.databasis WHERE name=@P1", 208, Some("sys.databasis"), false),
        ("SELECT /* culprit */ nam FROM sys.databases WHERE name=@P1", 207, Some("nam"), false),
        // The server only finds this one, a division by zero, when it runs the statement.
        (filled, 8_134, None, true),
    ];
    for (text, number, name, runs) in mistakes {
        let sent = Sent { sql: text.into(), parameters: vec![SqlParameter::NullText], row_limits: vec![1] };
        let (refused, has_run) = fault(&provider, &sent).await;
        let refused = refused.expect(text);
        let found = (refused.number, unknown_name(&refused), has_run);
        assert_eq!(found, (number, name, runs), "{text}: {}", refused.message);
    }
    let Statements { sent, mut wrong } = statements_for_everybody().await;
    let mut texts = BTreeMap::<_, (&Sent, BTreeSet<&str>)>::new();
    for (sent, reads) in &sent {
        let text = (sent.sql.as_str(), declared_types(&sent.parameters));
        texts.entry(text).or_insert_with(|| (sent, BTreeSet::new())).1.extend(reads);
    }
    let answers = stream::iter(texts.values()).map(|(sent, _)| fault(&provider, sent));
    let answers = answers.buffered(AT_ONCE).collect::<Vec<_>>().await;
    let (mut needed, mut has_run) = (BTreeSet::new(), 0);
    for (((text, types), (_, reads)), (refused, runs)) in texts.iter().zip(answers) {
        has_run += usize::from(runs);
        let Some(refused) = refused else { continue };
        let name = unknown_name(&refused);
        if let Some((name, _)) = ONLY_IN_AZURE.iter().find(|(known, _)| Some(*known) == name) {
            needed.insert(name);
        } else if !HAS_NO_FAULT.contains(&refused.number) {
            wrong.push(format!("{reads:?}: {}: {}\n{text}\nwith {types}", refused.number, refused.message));
        }
    }
    println!("release {release} read {} texts and ran {has_run} of them", texts.len());
    assert!(!texts.is_empty() && wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    for (name, why) in &ONLY_IN_AZURE {
        assert!(needed.contains(name), "no text is refused for {name} now, so the reason isn't needed: {why}");
    }
    assert!(has_run > 0, "no text fills a temp table now, so this test needs to run none");
}

/// Nothing excuses a text that the server can't read, or a name in it that the server doesn't know.
fn excused(known: &[Excused], sql: &str, error: &Error) -> Option<&'static str> {
    let native_code = error.diagnostic().and_then(|diagnostic| diagnostic.native_code());
    let has_number = |number| native_code == Some(DatabaseCode::Number(number));
    let (part, ..) = known.iter().find(|(part, number, _)| sql.contains(part) && has_number(*number))?;
    (!refuses_the_text(error)).then_some(part)
}

fn refuses_the_text(error: &Error) -> bool {
    use DatabaseFailure::{MissingObject, Syntax};
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class);
    matches!(class, Some(FailureClass::Database { kind: Syntax | MissingObject, .. }))
}

#[test]
fn no_reason_excuses_a_text_that_the_server_refuses() {
    let known: [Excused; 3] = [("a file", 25_718, "it's gone"), ("a file", 156, "a word"), ("a file", 207, "a column")];
    let error = |number, kind| Error::database(ErrorCode::QueryFailed, kind, Some(DatabaseCode::Number(number)));
    let excuses = |sql, error| excused(&known, sql, &error).is_some();
    assert!(excuses("SELECT a file", error(25_718, DatabaseFailure::Other)));
    assert!(!excuses("SELECT a file", error(25_719, DatabaseFailure::Other)), "another error than the known one");
    assert!(!excuses("SELECT a table", error(25_718, DatabaseFailure::Other)), "another statement");
    assert!(!excuses("SELECT a file", error(156, DatabaseFailure::Syntax)));
    assert!(!excuses("SELECT a file", error(207, DatabaseFailure::MissingObject)));
}

/// Each read as the host opens it, with the subject, the period and the rows of this server, and while somebody waits for a
/// row. An administrator gets everything. The other login has what the guide asks for on Azure SQL Database, and nothing on
/// the server. Whatever it doesn't get, somebody has to be told which right is missing.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs and its restricted login"]
async fn every_read_answers_an_administrator_and_tells_a_smaller_login_which_right_it_lacks() {
    let cancellation = CancellationToken::new();
    let fixture = OwnedSourceFixture::open("culprit-every-read").await.expect("the owned SQL Server");
    let login = fixture.limited_login().expect("the restricted login of the fixture");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let (answered, unplayed) = answered_on(release).await;
    let started = tokio::time::Instant::now();
    let (expired, (held, asked)) = finish_case(started + FOR_THE_READS, &cancellation, async {
        leave_a_failure(&fixture).await.unwrap();
        let row = HeldRow::prepare(&fixture).await.unwrap();
        login.change(LoginChange::LetReadItsDatabase).await.unwrap();
        let held = login.held().await;
        let platform = if release >= 16 { Platform::Since2022 } else { Platform::Before2022 }.name();
        let smaller = (MssqlBinding::bind(login.provider()), platform);
        let asked = Box::pin(ask_both(&fixture, (release, &answered), &row, smaller, &cancellation)).await;
        login.change(LoginChange::TakeBackItsDatabase).await.unwrap();
        row.end().await;
        (held, asked)
    })
    .await;
    let Asked { reads, needed, mut wrong } = asked;
    wrong.extend(unplayed);
    println!("release {release} answered {reads} reads in {:.1} s", started.elapsed().as_secs_f32());
    for (id, sources, _, why) in NOT_HERE.iter().filter(|(_, _, releases, _)| releases.contains(&release)) {
        let here = sources.iter().filter(|source| !needed.contains(&(*id, **source)));
        wrong.extend(here.map(|source| format!("{id} has {source} on this server now, so the reason is wrong: {why}")));
    }
    assert_eq!(held.unwrap(), HeldRights::READS_ITS_DATABASE);
    assert!(wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    assert!(!expired, "the live jobs have no more time for it");
}

#[derive(Default)]
struct Asked {
    reads: usize,
    /// What is in [`NOT_HERE`] and really isn't here.
    needed: BTreeSet<(&'static str, &'static str)>,
    wrong: Vec<String>,
}

/// It gets everything that the server has.
struct Administrator<'a> {
    fixture: &'a OwnedSourceFixture,
    captures: OwnedCaptures,
}

impl<'a> Administrator<'a> {
    fn of(fixture: &'a OwnedSourceFixture) -> Self {
        Self { fixture, captures: OwnedCaptures::new(fixture.provider()).unwrap() }
    }
}

impl Asked {
    /// The question of a read and its whole answer. Without one, `wrong` says why, or the server has nothing to ask about.
    /// `on_a_copy` is what the read declares for a database that can only be read, if this is one.
    async fn ask_all(
        &mut self,
        administrator: &mut Administrator<'_>,
        recipe: &RecipeDescriptor,
        (server, release, on_a_copy): (&ThisServer, i64, Option<OnStandby>),
        cancellation: &CancellationToken,
    ) -> Option<(CollectionRequest, Captured)> {
        let id = recipe.id.as_str();
        // Only an administrator sees everything that a question starts from.
        let hour = whole_hour(if id == HISTORY { 24 } else { 0 });
        let question = Box::pin(question(&mut administrator.captures, recipe, Some(server), &hour)).await;
        let not_asked = NOT_ASKED.iter().find(|(read, releases, _)| *read == id && releases.contains(&release));
        let request = match question {
            Ok((subject, selection)) => {
                let budget = recipe.budget.intersection(&CollectionBudget::default());
                CollectionRequest { subject, selection, budget }
            }
            Err(error) if not_asked.is_some() && lacks_its_beginning(&error) => return None,
            Err(error) => {
                self.wrong.push(format!("{id} can't be asked: {error:?}"));
                return None;
            }
        };
        let answer = Box::pin(administrator.captures.capture_request(request.clone(), cancellation)).await;
        if answer.is_err() {
            // Its session can still have a statement, so the next read gets another one.
            *administrator = Administrator::of(administrator.fixture);
        }
        let whole = match (answer, not_asked) {
            (Ok(captured), None) => captured,
            (Err(error), Some(_)) if lacks_its_beginning(&error) => return None,
            // One of them is only about copies.
            (Ok(captured), Some(_)) if on_a_copy.is_some() => captured,
            (Ok(_), Some((_, _, why))) => {
                self.wrong.push(format!("{id} can be asked now, so the reason is wrong: {why}"));
                return None;
            }
            (Err(error), _) => {
                self.wrong.push(format!("{id} has no answer: {error:?}"));
                return None;
            }
        };
        self.reads += 1;
        for (source, coverage) in sources(whole.source().unwrap()) {
            let Some(coverage) = coverage else { continue };
            // The log of the job shows what a server leaves out, and for a copy also what the read declares about it.
            if !coverage.complete_scope || coverage.state == SourceState::Unavailable {
                println!("release {release}: {id} lacks a part, on a copy {on_a_copy:?}: {coverage:?}");
            }
            let is_refused = coverage.error_code == Some(ErrorCode::QueryFailed);
            if !is_refused && coverage.state != SourceState::Unavailable {
                continue;
            }
            match not_here(id, source, release).filter(|_| !is_refused) {
                Some(known) => _ = self.needed.insert(known),
                None => self.wrong.push(format!("{id} has nothing from {source}: {coverage:?}")),
            }
        }
        Some((request, whole))
    }
}

async fn ask_both(
    fixture: &OwnedSourceFixture,
    (release, answered): (i64, &BTreeSet<&'static str>),
    row: &HeldRow,
    (login, platform): (MssqlBinding, &str),
    cancellation: &CancellationToken,
) -> Asked {
    let mut asked = Asked::default();
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let mut administrator = Administrator::of(fixture);
    let mut recipes = crate::mssql::recipes::declarations();
    recipes.sort_by_key(|recipe| recipe.id == ASKED_LAST);
    for recipe in recipes {
        let id = recipe.id.as_str();
        if !answered.contains(id) {
            continue;
        }
        if id == ASKED_LAST {
            row.has_waited(MssqlRequestExecution::KEEPS_PLAN_HANDLE_AFTER_MS).await;
        }
        let found = Box::pin(asked.ask_all(&mut administrator, &recipe, (&server, release, None), cancellation)).await;
        let Some((request, whole)) = found else { continue };
        let whole = whole.source().unwrap();
        let rows: Vec<_> = sources(whole)
            .into_iter()
            .filter_map(|(source, coverage)| Some((source, coverage?.records)))
            .filter(|(_, rows)| *rows > 0)
            .collect();
        println!("release {release}: {id} has {rows:?}");
        let is_new_in_a_later_one =
            || sources(whole).iter().any(|(_, read)| read.is_some_and(|read| read.state == SourceState::NotApplicable));
        match FINDS_ROWS.iter().find(|(read, _)| *read == id) {
            Some((_, releases)) if releases.contains(&release) && rows.is_empty() => {
                asked.wrong.push(format!("{id} finds nothing, although this case has something for it"));
            }
            // Nobody may take that for a server that has nothing.
            Some((_, releases)) if !releases.contains(&release) && !is_new_in_a_later_one() => {
                asked.wrong.push(format!("{id} doesn't say that release {release} can't show it: {rows:?}"));
            }
            _ => {}
        }
        let partial = Box::pin(ask_as(&login, &recipe, &request)).await;
        let untold = untold(whole, &partial, platform);
        asked.wrong.extend(untold.into_iter().map(|gap| format!("{id} doesn't say which right is missing: {gap}")));
        let silent = partial.as_ref().map(|partial| without_a_word(whole, partial)).unwrap_or_default();
        if !silent.is_empty() {
            // The rows can also have gone in the meantime. Then an administrator has none anymore either.
            let again = Box::pin(administrator.captures.capture_request(request, cancellation)).await.unwrap();
            let still = without_a_word(again.source().unwrap(), partial.as_ref().unwrap());
            let silent = silent.into_iter().filter(|source| still.contains(source));
            asked.wrong.extend(silent.map(|source| format!("{id} has no rows of {source} and calls that complete")));
        }
    }
    let all = crate::ProviderReads::lock_waits(&MssqlBinding::bind(fixture.provider())).await;
    let seen = crate::ProviderReads::lock_waits(&login).await;
    let locks = match (all, seen) {
        (Err(error), _) if error.code == ErrorCode::Unsupported => return asked,
        (Err(error), _) => format!("has no answer: {error:?}"),
        (Ok(all), _) if all.waits.is_empty() => "has no lock, although somebody waits".into(),
        (_, Ok(seen)) if seen.waits.is_empty() => "hides from the smaller login that somebody waits".into(),
        (_, Err(error)) if !names_what_to_grant(&error, platform) => {
            format!("doesn't say which right is missing: {error:?}")
        }
        _ => return asked,
    };
    asked.wrong.push(format!("Live's list of the locks {locks}"));
    asked
}

/// Whether the question is refused because nothing on this server led to it: nobody finds its beginning, or its beginning is
/// something else, and then the store doesn't take the answer.
fn lacks_its_beginning(error: &Error) -> bool {
    matches!(error.code, ErrorCode::InvalidInput | ErrorCode::Unsupported)
        || matches!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::Integrity)))
}

/// The line of [`NOT_HERE`] about this source of this read.
fn not_here(id: &str, source: &str, release: i64) -> Option<(&'static str, &'static str)> {
    let (id, sources, ..) =
        NOT_HERE.iter().find(|(read, _, releases, _)| *read == id && releases.contains(&release))?;
    Some((*id, *sources.iter().find(|known| **known == source)?))
}

/// Workspace puts the declared right into a refusal in the same way.
async fn ask_as(
    login: &MssqlBinding,
    recipe: &RecipeDescriptor,
    request: &CollectionRequest,
) -> Result<CollectionDescription> {
    let rights = DECLARED.iter().find(|read| recipe.id == read.id).unwrap().rights.named;
    let source = login.telemetry_source(TelemetryRequest::Ordinary(request))?;
    let mut source = culprit_read::with_declared_rights(source, rights);
    let answer = capture(source.as_mut(), request).await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", recipe.id);
    answer.map(|(description, _)| description)
}

/// What the login gets less than an administrator, wherever nobody is told what to do about it.
fn untold(whole: &CollectionDescription, answer: &Result<CollectionDescription>, platform: &str) -> Vec<String> {
    let partial = match answer {
        Ok(partial) => partial,
        Err(error) if names_what_to_grant(error, platform) => return Vec::new(),
        Err(error) => return vec![format!("{error:?}")],
    };
    let whole: BTreeMap<_, _> = sources(whole).into_iter().collect();
    let mut untold = Vec::new();
    for (source, coverage) in sources(partial) {
        let Some(coverage) = coverage else { continue };
        let before = whole.get(source).copied().flatten();
        let is_less = before.is_none_or(|before| {
            before.complete_scope && !coverage.complete_scope
                || before.state != SourceState::Unavailable && coverage.state == SourceState::Unavailable
        });
        let told = match &coverage.missing_right {
            Some(MissingRight::Named { rights }) => says_what_to_grant(rights, platform),
            Some(MissingRight::NotKnown) => false,
            None => !is_less,
        };
        if !told {
            untold.push(format!("{source}: {coverage:?}"));
        }
    }
    untold
}

/// The sources that have no rows for the login and call that complete, although an administrator has some.
fn without_a_word<'a>(whole: &CollectionDescription, partial: &'a CollectionDescription) -> Vec<&'a str> {
    let whole: BTreeMap<_, _> = sources(whole).into_iter().collect();
    let has_rows = |source: &str| whole.get(source).copied().flatten().is_some_and(|whole| whole.records > 0);
    let is_empty = |partial: &StateSourceCoverage| partial.complete_scope && partial.records == 0;
    sources(partial)
        .into_iter()
        .filter(|(source, partial)| partial.is_some_and(is_empty) && has_rows(source))
        .map(|(source, _)| source)
        .collect()
}

fn names_what_to_grant(error: &Error, platform: &str) -> bool {
    match error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()) {
        Some(SourceRefusal::MissingRight { rights, .. }) => says_what_to_grant(rights, platform),
        _ => false,
    }
}

/// Whether one of them is for this server and the login doesn't have it yet. Its right to the state of its database covers
/// the two narrower ones that SQL Server 2022 made of it.
fn says_what_to_grant(rights: &[String], platform: &str) -> bool {
    let has = |right: &str| {
        ON_ITS_DATABASE.contains(&right) || right.starts_with("VIEW DATABASE ") && right.ends_with(" STATE")
    };
    rights.iter().any(|right| {
        let (right, platforms) = right.split_once(" (").unwrap_or((right, platform));
        platforms.contains(platform) && right.split(" + ").any(|right| !has(right))
    })
}

#[test]
fn only_a_right_that_changes_something_on_this_server_helps() {
    let says = |right: &str| says_what_to_grant(&[right.to_owned()], Platform::Since2022.name());
    assert!(says("VIEW SERVER PERFORMANCE STATE") && says("VIEW SERVER PERFORMANCE STATE (SQL Server 2022+)"));
    assert!(says("VIEW DATABASE STATE + VIEW DEFINITION"));
    assert!(!says("VIEW SERVER STATE (SQL Server 2012-2019)"), "that's the name on an older server");
    assert!(!says("VIEW DATABASE STATE") && !says("VIEW DATABASE PERFORMANCE STATE"), "it has that one");
}

/// The one that ended so many hours before the last full hour.
fn whole_hour(before: i64) -> Value {
    let at = |hours_ago| (Utc::now() - TimeDelta::hours(hours_ago)).format("%Y-%m-%dT%H:00:00Z").to_string();
    json!({"window": [at(before + 1), at(before)]})
}
