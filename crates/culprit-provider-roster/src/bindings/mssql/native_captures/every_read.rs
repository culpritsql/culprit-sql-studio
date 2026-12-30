//! Every read of the table on a real server, once. A statement that the server can't run fails here in every live job, so
//! neither a new read nor a changed one needs a live test of its own to show that its SQL works.
use super::{
    super::telemetry_routes::{
        recorded::{answered_on, sources, statements_for},
        scheduled::capture,
    },
    questions::{question, this_server},
    *,
};
use chrono::{TimeDelta, Utc};
use culprit_model::{
    Error, ErrorCode, SourceState, StateSourceCoverage,
    coverage::MissingRight,
    error::{DatabaseCode, DatabaseFailure, FailureClass, SourceRefusal},
};
use culprit_mssql::rights::Platform;
use culprit_mssql_provider::{
    capture_recipes::DECLARED,
    native_test_support::{
        HeldRights, HeldRow, LoginChange, ON_ITS_DATABASE, OwnedSourceFixture, ask, finish_case, leave_a_failure,
        release_and_database, scripted::recorded::Sent,
    },
};
use culprit_protocol::SourceShutdown;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

/// The live jobs have only a few minutes for everything. SQL Server 2022 has the most to answer: about 40 seconds for both
/// tests, and on a slow machine nearly a minute. A limit close to that would fail with the machine and not with a read.
const FOR_THE_STATEMENTS: Duration = Duration::from_secs(40);
const FOR_THE_READS: Duration = Duration::from_secs(60);

/// What this server can't answer: a part of the statement, the number of the error that it has for it, and the reason. What
/// only Azure answers needs no line here, because the declaration of its read says so.
const NEEDS_MORE: [Excused; 0] = [];
type Excused = (&'static str, u32, &'static str);

/// A source of a read that has nothing on this server, and why.
const NOT_HERE: [(&str, &str); 0] = [];

/// The reads whose question starts from something that this case doesn't have, and who asks the whole question instead: a
/// live test, or only the trial of what a read costs. The server still gets the text of each one, in the test of the
/// statements.
const NOT_ASKED: [(&str, &str); 12] = [
    ("mssql.columnstore-rowgroups", "no table has a columnstore index. The test in rowgroups.rs makes one"),
    ("mssql.focused-compiler-admission", "no request waits to compile. Only the trial of the costs has one"),
    ("mssql.focused-page-task-holders", "no request waits for a page. The test in holders.rs has one"),
    ("mssql.focused-page-wait", "no request waits for a page. The test in page_wait.rs has one"),
    ("mssql.focused-page-wait-writers", "no request waits for a page. The test in writers.rs has one"),
    ("mssql.focused-request-memory", "no request has memory for its query. The test in request_memory.rs has one"),
    ("mssql.focused-shared-compiler-admission", "no request waits to compile. Only the trial of the costs has one"),
    (
        "mssql.focused-shared-tempdb-page-wait",
        "no request waits for a page of tempdb. Only the trial of the costs has one",
    ),
    ("mssql.full-text-populations", "no table has a full-text index. The tests in full_text.rs make one"),
    ("mssql.page-wait-tasks", "no request waits for a page. The test in holders.rs has one"),
    ("mssql.readable-secondary-recovery", "no secondary. Workspace's test native_mssql_readable_secondary.rs has one"),
    ("mssql.table-memory", "nobody chose a table. The test in table_memory.rs does"),
];

/// This case leaves something for them to find.
const FINDS_ROWS: [&str; 3] = ["mssql.activity", "mssql.blocking", "mssql.native-failures"];

/// A few statements refuse to run in another database than the one that their read was asked about.
fn in_this_database(sent: &Sent, database: i64) -> Sent {
    let recorded = format!("database_id<>{} THROW", culprit_mssql::reads::RECORDED_DATABASE);
    Sent { sql: sent.sql.replace(&recorded, &format!("database_id<>{database} THROW")), ..sent.clone() }
}

/// The values come from recordings, so most answers have no rows. That the server takes the statement and all its columns is
/// what counts.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn a_real_server_answers_every_statement_of_every_read() {
    let started = Instant::now();
    let fixture = OwnedSourceFixture::open("culprit-every-statement").await.expect("the owned SQL Server");
    let provider = fixture.provider();
    let [release, database] = release_and_database(&provider).await.unwrap();
    let statements = statements_for(release).await;
    let (mut wrong, mut needed) = (Vec::new(), BTreeSet::new());
    for (sent, reads) in &statements {
        let Err(error) = ask(&provider, &in_this_database(sent, database)).await else { continue };
        match excused(&NEEDS_MORE, &sent.sql, &error) {
            Some(part) => _ = needed.insert(part),
            None => wrong.push(format!("{reads:?} can't ask this: {error:?}\n{}", sent.sql)),
        }
    }
    println!("release {release} answered {} statements in {:.1} s", statements.len(), started.elapsed().as_secs_f32());
    assert!(!statements.is_empty() && wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    for (part, _, why) in NEEDS_MORE {
        assert!(needed.contains(part), "this server answers it now, so the reason is wrong: {part}: {why}");
    }
    assert!(started.elapsed() < FOR_THE_STATEMENTS, "the live jobs have no more time for it");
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
    let answered = answered_on(release).await;
    let started = tokio::time::Instant::now();
    let (expired, (held, asked)) = finish_case(started + FOR_THE_READS, &cancellation, async {
        leave_a_failure(&fixture).await.unwrap();
        let row = HeldRow::prepare(&fixture).await.unwrap();
        login.change(LoginChange::LetReadItsDatabase).await.unwrap();
        let held = login.held().await;
        let platform = if release >= 16 { Platform::Since2022 } else { Platform::Before2022 }.name();
        let smaller = (MssqlBinding::bind(login.provider()), platform);
        let asked = Box::pin(ask_both(&fixture, &answered, smaller, &cancellation)).await;
        login.change(LoginChange::TakeBackItsDatabase).await.unwrap();
        row.end().await;
        (held, asked)
    })
    .await;
    let Asked { reads, needed, mut wrong } = asked;
    println!("release {release} answered {reads} reads in {:.1} s", started.elapsed().as_secs_f32());
    let unneeded = NOT_HERE.iter().filter(|(source, _)| !needed.contains(source));
    wrong.extend(unneeded.map(|(source, why)| format!("this server has {source} now, so the reason is wrong: {why}")));
    assert_eq!(held.unwrap(), HeldRights::READS_ITS_DATABASE);
    assert!(wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    assert!(!expired, "the live jobs have no more time for it");
}

#[derive(Default)]
struct Asked {
    reads: usize,
    /// The lines of [`NOT_HERE`] that are true.
    needed: BTreeSet<&'static str>,
    wrong: Vec<String>,
}

async fn ask_both(
    fixture: &OwnedSourceFixture,
    answered: &BTreeSet<&'static str>,
    (login, platform): (MssqlBinding, &str),
    cancellation: &CancellationToken,
) -> Asked {
    let mut asked = Asked::default();
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let captures = || OwnedCaptures::new(fixture.provider()).unwrap();
    let mut administrator = captures();
    for recipe in crate::mssql::recipes::declarations() {
        let id = recipe.id.as_str();
        if !answered.contains(id) {
            continue;
        }
        // Only an administrator sees everything that a question starts from.
        let question = Box::pin(question(&mut administrator, &recipe, Some(&server), &last_hour())).await;
        let not_asked = NOT_ASKED.iter().find(|(read, _)| *read == id);
        let request = match (question, not_asked) {
            (Ok((subject, selection)), None) => CollectionRequest { subject, selection, budget: recipe.budget.clone() },
            (Err(error), Some(_)) if error.code == ErrorCode::InvalidInput => continue,
            (Ok(_), Some((_, why))) => {
                asked.wrong.push(format!("{id} can be asked now, so the reason is wrong: {why}"));
                continue;
            }
            (Err(error), _) => {
                asked.wrong.push(format!("{id} can't be asked: {error:?}"));
                continue;
            }
        };
        let whole = match Box::pin(administrator.capture_request(request.clone(), cancellation)).await {
            Ok(captured) => captured,
            Err(error) => {
                asked.wrong.push(format!("{id} has no answer: {error:?}"));
                // Its session can still have a statement, so the next read gets another one.
                administrator = captures();
                continue;
            }
        };
        let whole = whole.source().unwrap();
        asked.reads += 1;
        for (source, coverage) in sources(whole) {
            let Some(coverage) = coverage else { continue };
            let is_refused = coverage.error_code == Some(ErrorCode::QueryFailed);
            if !is_refused && coverage.state != SourceState::Unavailable {
                continue;
            }
            match NOT_HERE.iter().find(|(known, _)| !is_refused && *known == source) {
                Some((known, _)) => _ = asked.needed.insert(*known),
                None => asked.wrong.push(format!("{id} has nothing from {source}: {coverage:?}")),
            }
        }
        let rows = sources(whole).into_iter().filter_map(|(_, coverage)| coverage).map(|coverage| coverage.records);
        if FINDS_ROWS.contains(&id) && rows.sum::<u32>() == 0 {
            asked.wrong.push(format!("{id} finds nothing, although this case has something for it"));
        }
        let partial = Box::pin(answer(&login, &recipe, &request)).await;
        let untold = untold(whole, &partial, platform);
        asked.wrong.extend(untold.into_iter().map(|gap| format!("{id} doesn't say which right is missing: {gap}")));
        let silent = partial.as_ref().map(|partial| without_a_word(whole, partial)).unwrap_or_default();
        if !silent.is_empty() {
            // The rows can also have gone in the meantime. Then an administrator has none anymore either.
            let again = Box::pin(administrator.capture_request(request, cancellation)).await.unwrap();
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

/// Workspace puts the declared right into a refusal in the same way.
async fn answer(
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
        Some(SourceRefusal::MissingRight { rights }) => says_what_to_grant(rights, platform),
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

/// Query Store has closed the hour before this one.
fn last_hour() -> Value {
    let at = |hours_ago| (Utc::now() - TimeDelta::hours(hours_ago)).format("%Y-%m-%dT%H:00:00Z").to_string();
    json!({"window": [at(1), at(0)]})
}
