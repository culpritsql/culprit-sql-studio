//! What a server says while nobody gets a page of tempdb. Then somebody needs to know who fills it or who holds the page, so
//! the reads that say it must not need a page there themselves.
use super::{
    super::telemetry_routes::recorded::{Statements, statements_for},
    every_read::{in_this_database, with_real_handles},
    questions::{ThisServer, question, this_server},
    *,
};
use crate::mssql::{EngineFact, MssqlFact, MssqlObservationBodyExt as _};
use culprit_core::ObservationBody;
use culprit_model::{MeasurementScope, SourceState, StateSourceCoverage, plan::DefinitionPayload};
use culprit_mssql::{
    activity::reads::sql::{NO_SPOOLS, WITHOUT_TEMPDB},
    request_work::{MssqlCurrentPlanUnavailable, original::MssqlCurrentRequestPlan},
    test_support::recorded::PolledIn,
};
use culprit_mssql_provider::native_test_support::{
    FullTempdb, Handles, HotPage, KeptRows, OwnedSourceFixture, a_table, ask, kept_rows, release_and_database,
    scripted::recorded::Sent,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

/// These ask about everybody, and the others about a request that a poll saw.
const ABOUT_EVERYBODY: [&str; 3] =
    ["mssql.task-space", "mssql.page-wait-targets", "mssql.shared-tempdb-page-wait-targets"];
/// SQL Server names the object of a page since 2019.
const NAMES_PAGES: i64 = 15;
/// So often everybody wants the page, and each time every read has to answer.
const LOOKS: usize = 5;
/// A wait for the hot page takes less than a millisecond, so most answers come after it. In 58 trials up to 12 of them came too
/// late before one named the table, and on a busy machine once all of 30. Of those that came too late, 3 of 10 also said that
/// the server couldn't show the page.
const MOST_ANSWERS: usize = 100;

/// A statement could also keep rows in tempdb although it has no table of its own, and its plan says so.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn who_has_all_of_tempdb_is_named_although_nobody_gets_a_page_there() {
    let started = Instant::now();
    let fixture = OwnedSourceFixture::open("culprit-full-tempdb-reads").await.expect("the owned SQL Server");
    let provider = fixture.provider();
    let [release, database] = release_and_database(&provider).await.unwrap();
    let handles = Handles::of(&fixture).await.unwrap();
    let table = a_table(&fixture).await.unwrap();
    let columns = async |question: &Sent| ask(&provider, question).await.ok()?.pop();
    // What can't be played fails in the test of every statement.
    let Statements { sent, .. } = statements_for(release, columns).await;
    let statements: Vec<_> = sent
        .iter()
        .flat_map(|(sent, reads)| {
            with_real_handles(in_this_database(sent, [database, table]), &handles)
                .into_iter()
                .map(move |(sent, _)| (sent, reads))
        })
        .collect();
    let is_ours = |reads: &BTreeSet<&str>| WITHOUT_TEMPDB.iter().any(|ours| reads.contains(ours));
    let ours: Vec<_> = statements.iter().filter(|(_, reads)| is_ours(reads)).map(|(sent, _)| sent.clone()).collect();
    assert!(!ours.is_empty());
    let kept = what_they_keep(&fixture, &ours).await;

    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let mut captures = OwnedCaptures::new(fixture.provider()).unwrap();
    let mut questions = Vec::new();
    for id in ABOUT_EVERYBODY.into_iter().filter(|id| can_ask(id, release)) {
        questions.push((id, about_everybody(&mut captures, id, &server).await));
    }
    let mut full = FullTempdb::prepare(&fixture).await.unwrap();
    // Everything that could fail an assertion waits until tempdb has pages again.
    let mut need_a_page = BTreeMap::<_, Vec<_>>::new();
    for (sent, reads) in &statements {
        if let Err(error) = ask(&provider, sent).await {
            need_a_page
                .entry(reads.iter().copied().collect::<Vec<_>>())
                .or_default()
                .push(format!("{error:?}\n{}", sent.sql));
        }
    }
    let mut answers = Vec::new();
    for (id, request) in &questions {
        let answer = Box::pin(captures.capture_request(request.clone(), &CancellationToken::new())).await;
        if answer.is_err() {
            captures = OwnedCaptures::new(fixture.provider()).unwrap();
        }
        answers.push((*id, answer));
    }
    let runs = what_it_runs(&fixture, &server).await;
    let (still_full, owner) = (full.has_no_page().await, full.session);
    full.end().await;

    println!("release {release}: {} s", started.elapsed().as_secs());
    let others = need_a_page.keys().filter(|reads| !reads.iter().any(|read| WITHOUT_TEMPDB.contains(read)));
    println!("not one of these answers when tempdb is full: {:?}", others.collect::<Vec<_>>());
    assert!(still_full, "tempdb had pages again before everybody was asked");
    let failed: Vec<_> =
        need_a_page.iter().filter(|(reads, _)| reads.iter().any(|read| WITHOUT_TEMPDB.contains(read))).collect();
    assert!(failed.is_empty(), "these need a page of tempdb: {failed:#?}");
    for (id, answer) in &answers {
        let answer = answer.as_ref().unwrap_or_else(|error| panic!("{id} has no answer: {error:?}"));
        let says = whole(answer).unwrap_or_else(|why| panic!("{id}: {why}"));
        println!("{id} answered with {says} rows");
    }
    let tasks = answers.iter().find(|(id, _)| *id == "mssql.task-space").unwrap().1.as_ref().unwrap();
    let mut tasks = tasks_in(tasks);
    let named = tasks.find(|task| task.task.session_id == owner.to_string()).expect("who has all of tempdb");
    assert!(named.user_allocated_pages.is_some_and(|pages| pages.get() > 0), "{named:?}");
    let request = named.request.as_ref().expect("what it runs");
    let application = request.client.as_ref().and_then(|client| client.application.as_deref());
    assert_eq!(application, Some(FullTempdb::OWNER));
    assert!(kept.is_empty(), "the plans of these keep rows in tempdb: {kept:#?}");
    let text = runs.unwrap_or_else(|error| panic!("nobody knows what the request runs: {error:?}"));
    println!("the request that has all of tempdb runs {text}");
}

/// The text of the request that has all of tempdb, from the question about the work of one request. The plan has to wait until
/// tempdb has pages again. The request goes from one statement to the next, so an answer can come after the one that the poll
/// saw.
async fn what_it_runs(fixture: &OwnedSourceFixture, server: &ThisServer) -> Result<String> {
    let recipe = declared("mssql.current-request-work");
    let mut others = Vec::new();
    for _ in 0..MOST_ANSWERS {
        let mut captures = OwnedCaptures::new(fixture.provider())?;
        let (subject, selection) =
            Box::pin(question(&mut captures, &recipe, Some(server), PolledIn::Database, &Value::Null)).await?;
        let request = CollectionRequest { subject, selection, budget: as_a_collector_grants(&recipe) };
        let answer = Box::pin(captures.capture_request(request, &CancellationToken::new())).await?;
        let point = facts(&answer).find_map(|body| match body {
            ObservationBody::Engine(EngineFact::Mssql(fact)) => fact.current_request_work(),
            _ => None,
        });
        let Some(point) = point else { continue };
        let reason = MssqlCurrentPlanUnavailable::TempdbFull;
        let without_a_plan = point.work.current_plan == MssqlCurrentRequestPlan::Unavailable { reason };
        match &point.statement {
            DefinitionPayload::Available { text, .. } if without_a_plan => return Ok(text.clone()),
            _ => others.push(format!("{:?}, {:?}", point.statement.is_available(), point.work.current_plan)),
        }
    }
    Err(culprit_model::Error::invalid(format!("the answers were {others:#?}")))
}

/// What the plans of these statements keep, each as the read sends it. Some have no hint against it, because they read a
/// single view.
async fn what_they_keep(fixture: &OwnedSourceFixture, statements: &[Sent]) -> Vec<(String, Vec<KeptRows>)> {
    assert!(statements.iter().any(|sent| sent.sql.contains(NO_SPOOLS)));
    let kept = kept_rows(fixture, statements).await.unwrap();
    let unknown = kept.iter().filter(|kept| kept.is_none()).count();
    println!("the server shows no plan for {unknown} of {} statements", kept.len());
    let kept = statements.iter().zip(kept).filter_map(|(sent, kept)| Some((sent.sql.clone(), kept?)));
    kept.filter(|(_, kept)| !kept.is_empty()).collect()
}

/// Sixteen sessions want the same page, and every read answers each time. One of the looks finds somebody who waits, names the
/// table of the page, and the question about that one request answers too. Who holds the page is also asked where the server
/// doesn't say what a page belongs to. The page is in the first file of tempdb, and then in another one.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn who_waits_for_a_hot_page_of_tempdb_is_named_while_everybody_wants_it() {
    let started = Instant::now();
    let fixture = OwnedSourceFixture::open("culprit-hot-page-reads").await.expect("the owned SQL Server");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let mut captures = OwnedCaptures::new(fixture.provider()).unwrap();
    let mut questions = Vec::new();
    for id in ABOUT_EVERYBODY.into_iter().filter(|id| can_ask(id, release)) {
        questions.push((id, about_everybody(&mut captures, id, &server).await));
    }
    // SQL Server says less about the first file of tempdb than about the others.
    for is_in_the_first_file in [true, false] {
        let Some(hot) = HotPage::prepare(&fixture, is_in_the_first_file).await.unwrap() else {
            println!("release {release}: tempdb has only one file");
            continue;
        };
        let file = if is_in_the_first_file { "the first file" } else { "another file" };
        let mut wrong = Vec::new();
        let mut named = BTreeSet::new();
        let mut slowest = BTreeMap::new();
        for look in 0..LOOKS {
            for (id, request) in &questions {
                let asked = Instant::now();
                let answer = Box::pin(captures.capture_request(request.clone(), &CancellationToken::new())).await;
                let took = asked.elapsed().as_millis();
                slowest.entry(*id).and_modify(|most: &mut u128| *most = took.max(*most)).or_insert(took);
                match answer {
                    Ok(answer) => {
                        wrong.extend(whole(&answer).err().map(|why| format!("look {look}: {id}: {why}")));
                        named.extend(waiters_of_the_hot_page(&answer, is_in_the_first_file).map(|_| *id));
                        named.extend(writers_with_a_table(&answer).map(|_| *id));
                    }
                    Err(error) => {
                        wrong.push(format!("look {look}: {id} has no answer: {error:?}"));
                        captures = OwnedCaptures::new(fixture.provider()).unwrap();
                    }
                }
            }
        }
        let mut focused = Vec::new();
        for polled in [PolledIn::Database, PolledIn::Server] {
            if release >= NAMES_PAGES {
                focused.push((polled, one_waiter(&fixture, &server, polled, is_in_the_first_file).await));
            }
        }
        let mut held = Vec::new();
        for polled in [PolledIn::Database, PolledIn::Server] {
            held.push((polled, holder_of_a_page(&fixture, &server, polled).await));
        }
        hot.end().await;
        let seconds = started.elapsed().as_secs();
        println!("release {release}, {file}: {seconds} s so far, the slowest answers took {slowest:?} ms");
        assert!(wrong.is_empty(), "{file}: {wrong:#?}");
        for (polled, found) in focused {
            let found = found.unwrap_or_else(|error| panic!("{file}, after the poll of a {polled:?}: {error:?}"));
            assert!(found > 0, "the question about one request found its page after the poll of a {polled:?}");
        }
        for (polled, answer) in held {
            let answer =
                answer.unwrap_or_else(|error| panic!("who holds a page after the poll of a {polled:?}: {error:?}"));
            println!("after the poll of a {polled:?}: {:?}, {:?}", answer.before.holder.relation, answer.target_state);
            let expected = match polled {
                PolledIn::Database => MeasurementScope::Database,
                PolledIn::Server => MeasurementScope::Server,
            };
            assert_eq!(answer.measured_in(), expected);
            assert!(answer.final_target.is_none(), "nobody can compare what a page of tempdb belongs to");
        }
        assert!(named.contains("mssql.task-space"), "nobody of those who have a table: {named:?}");
        if release >= NAMES_PAGES {
            let id = "mssql.shared-tempdb-page-wait-targets";
            assert!(named.contains(id), "nobody who waits for a page in {file}: {named:?}");
        }
    }
}

/// The question that an incident asks about one request, from the poll that saw it to the answer.
async fn one_waiter(
    fixture: &OwnedSourceFixture,
    server: &ThisServer,
    polled: PolledIn,
    is_in_the_first_file: bool,
) -> Result<usize> {
    let recipe = declared("mssql.focused-shared-tempdb-page-wait");
    let mut last = culprit_model::Error::invalid("never tried");
    let mut others = Vec::new();
    // The wait is short, so the poll can miss it, and it can end before the question.
    for _ in 0..MOST_ANSWERS {
        let mut captures = OwnedCaptures::new(fixture.provider())?;
        let (subject, selection) =
            match Box::pin(question(&mut captures, &recipe, Some(server), polled, &Value::Null)).await {
                Ok(question) => question,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
        let request = CollectionRequest { subject, selection, budget: as_a_collector_grants(&recipe) };
        let answer = Box::pin(captures.capture_request(request, &CancellationToken::new())).await?;
        whole(&answer).map_err(culprit_model::Error::invalid)?;
        let found = waiters_of_the_hot_page(&answer, is_in_the_first_file).count();
        if found > 0 {
            println!("after the poll of a {polled:?}, these answers came too late: {others:#?}");
            return Ok(found);
        }
        others.push(facts(&answer).filter_map(|body| body.page_wait()).map(became).collect::<Vec<_>>());
    }
    println!(
        "after the poll of a {polled:?} the other answers were {others:#?}, and the last question that failed: {last:?}"
    );
    Err(culprit_model::Error::invalid("none of the answers came while somebody still waited for the hot page"))
}

/// What became of a wait, and what is known about its page.
fn became(page: &PageWaitObservation) -> String {
    let checks = [&page.before_check, &page.after_check];
    let [before, after] = checks.map(|check| check.as_ref().map(|check| (check.request, check.wait)));
    let table = page.target.as_ref().and_then(|target| target.object.as_ref()).map(|object| object.name.as_str());
    format!(
        "{:?} for {:?}, before {before:?}, after {after:?}, {:?}, {table:?}, {:?}",
        page.request.wait.as_ref().and_then(|wait| wait.native_type.as_deref()),
        page.observed_address,
        page.resolution,
        page.read_once,
    )
}

/// The question that an incident asks about one waiting task, from the poll that saw its request to the answer. A page is held
/// so briefly that the answer often has nobody by then, but it always says what became of the wait.
async fn holder_of_a_page(
    fixture: &OwnedSourceFixture,
    server: &ThisServer,
    polled: PolledIn,
) -> Result<Box<PageTaskHolderObservation>> {
    let recipe = declared("mssql.focused-page-task-holders");
    let mut last = culprit_model::Error::invalid("never tried");
    for _ in 0..super::questions::TRIES * 3 {
        let mut captures = OwnedCaptures::new(fixture.provider())?;
        let (subject, selection) =
            match Box::pin(question(&mut captures, &recipe, Some(server), polled, &Value::Null)).await {
                Ok(question) => question,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
        let request = CollectionRequest { subject, selection, budget: as_a_collector_grants(&recipe) };
        let answer = Box::pin(captures.capture_request(request, &CancellationToken::new())).await?;
        whole(&answer).map_err(culprit_model::Error::invalid)?;
        let mut points = facts(&answer).filter_map(|body| match body {
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(point))) => Some(point.clone()),
            _ => None,
        });
        return points.next().ok_or_else(|| culprit_model::Error::invalid("the answer says nothing about the task"));
    }
    Err(last)
}

fn can_ask(id: &str, release: i64) -> bool {
    id != "mssql.shared-tempdb-page-wait-targets" || release >= NAMES_PAGES
}

fn declared(id: &str) -> RecipeDescriptor {
    crate::mssql::recipes::declarations().into_iter().find(|recipe| recipe.id == id).unwrap()
}

async fn about_everybody(captures: &mut OwnedCaptures, id: &str, server: &ThisServer) -> CollectionRequest {
    let recipe = declared(id);
    let (subject, selection) =
        Box::pin(question(captures, &recipe, Some(server), PolledIn::Database, &Value::Null)).await.unwrap();
    CollectionRequest { subject, selection, budget: as_a_collector_grants(&recipe) }
}

/// A read may declare more room than a collector's whole store has.
fn as_a_collector_grants(recipe: &RecipeDescriptor) -> CollectionBudget {
    CollectionBudget::default().intersection(&recipe.budget)
}

/// How many rows the answer has. Every source of it was read.
fn whole(answer: &Captured) -> std::result::Result<usize, String> {
    let source = answer.source().map_err(|error| format!("{error:?}"))?;
    let unread = |(name, coverage): (&str, Option<&StateSourceCoverage>)| match coverage {
        Some(coverage) if coverage.state == SourceState::Unavailable || coverage.error_code.is_some() => {
            Some(format!("{name} wasn't read: {coverage:?}"))
        }
        _ => None,
    };
    match super::super::telemetry_routes::recorded::sources(source).into_iter().find_map(unread) {
        Some(why) => Err(why),
        None => Ok(answer.records.len()),
    }
}

fn facts(answer: &Captured) -> impl Iterator<Item = &ObservationBody> {
    answer.records.iter().filter_map(|record| match &record.record {
        TelemetryRecord::Operational(row) => Some(&row.body),
        _ => None,
    })
}

fn tasks_in(answer: &Captured) -> impl Iterator<Item = &TaskSpaceObservation> {
    facts(answer).filter_map(|body| match body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(task))) => Some(task.as_ref()),
        _ => None,
    })
}

fn writers_with_a_table(answer: &Captured) -> impl Iterator<Item = &TaskSpaceObservation> {
    tasks_in(answer).filter(|task| {
        let application = task.request.as_ref().and_then(|request| request.client.as_ref()?.application.as_deref());
        application == Some(HotPage::WRITER) && task.user_allocated_pages.is_some_and(|pages| pages.get() > 0)
    })
}

fn waiters_of_the_hot_page(
    answer: &Captured,
    is_in_the_first_file: bool,
) -> impl Iterator<Item = &PageWaitObservation> {
    facts(answer).filter_map(|body| body.page_wait()).filter(move |page| {
        page.target.as_ref().is_some_and(|target| {
            let is_its_table = target.object.as_ref().is_some_and(|object| object.name == HotPage::TABLE);
            is_its_table && (target.header.file_id == 1) == is_in_the_first_file
        })
    })
}
