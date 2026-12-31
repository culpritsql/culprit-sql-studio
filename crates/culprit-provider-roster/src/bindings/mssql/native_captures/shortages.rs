//! Who waits for memory while others have all of it: to compile a statement, or to run a query.
use super::{
    questions::{TRIES, ThisServer, question, this_server},
    smaller_login::{SmallerLogin, with_smaller_login},
    *,
};
use crate::mssql::{EngineFact, MssqlFact};
use culprit_core::ObservationBody;
use culprit_mssql::{
    request_work::{compiler::focus::CompilerEvidence as _, memory::ExecutionGrantState},
    test_support::recorded::PolledIn,
};
use culprit_mssql_portable::reports::focus::CompilationAdmissionMembership;
use culprit_mssql_provider::native_test_support::{
    BusyCompilers, BusyMemory, CompileLook, HeldRights, OwnedSourceFixture, finish_case, release_and_database,
};
use serde_json::Value;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(180);
/// Which read asks about the request, and what was polled when an incident found it.
type Asked = (&'static str, PolledIn);
const ABOUT_QUERIES: [Asked; 2] =
    [("mssql.focused-request-memory", PolledIn::Database), ("mssql.focused-request-memory", PolledIn::Server)];
const ABOUT_COMPILERS: [Asked; 3] = [
    ("mssql.focused-compiler-admission", PolledIn::Database),
    ("mssql.focused-shared-compiler-admission", PolledIn::Server),
    ("mssql.focused-shared-compiler-admission", PolledIn::Database),
];
/// How often the case looks at who compiles, to show what tells such a request from the others.
const LOOKS: usize = 20;

/// Each question finds its request while that still waits, and a gateway at which somebody waits.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs and its restricted login"]
async fn who_waits_to_compile_is_found_with_the_gateway_that_lets_nobody_in() {
    let fixture = OwnedSourceFixture::open("culprit-compile-memory").await.expect("the owned SQL Server");
    in_a_shortage(&fixture, async |server, login| {
        let mut busy = BusyCompilers::prepare(&fixture).await.unwrap();
        for _ in 0..LOOKS {
            show(&busy.look().await.unwrap());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        busy.end_others().await.unwrap();
        let waiting = async || Ok(busy.look().await?.waiting() as i64);
        let answers = all_asked(&fixture, server, login, &ABOUT_COMPILERS, waiting, waits_at_a_gateway).await;
        busy.end().await;
        answers
    })
    .await;
}

/// Each question finds its query while that still waits, with how many wait for the same memory.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs and its restricted login"]
async fn who_waits_for_the_memory_of_a_query_is_found_with_everybody_who_waits_for_it() {
    let fixture = OwnedSourceFixture::open("culprit-query-memory").await.expect("the owned SQL Server");
    let mut waiting = 0;
    in_a_shortage(&fixture, async |server, login| {
        let mut busy = BusyMemory::prepare(&fixture).await.unwrap();
        waiting = busy.waiting().await.unwrap();
        let answers =
            all_asked(&fixture, server, login, &ABOUT_QUERIES, async || busy.waiting().await, waits_for_a_grant).await;
        busy.end().await;
        answers
    })
    .await;
    println!("{waiting} queries waited");
}

type Answer = (Asked, Result<(usize, Vec<String>)>);

/// Everything that could fail an assertion waits until the shortage is over.
async fn in_a_shortage(
    fixture: &OwnedSourceFixture,
    work: impl AsyncFnOnce(&ThisServer, &SmallerLogin) -> Vec<Answer>,
) {
    let cancellation = CancellationToken::new();
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let started = tokio::time::Instant::now();
    let asked = with_smaller_login(fixture, release, async |login| work(&server, login).await);
    let (expired, (answers, held)) = finish_case(started + LIMIT, &cancellation, asked).await;
    println!("release {release}: {:.1} s", started.elapsed().as_secs_f32());
    for ((id, polled), answer) in answers {
        let (tries, untold) = answer.unwrap_or_else(|error| panic!("{id} after the poll of a {polled:?}: {error:?}"));
        println!("{id} after the poll of a {polled:?} found somebody with question {tries}");
        assert!(untold.is_empty(), "{untold:#?}");
    }
    assert_eq!(held.unwrap(), HeldRights::READS_ITS_DATABASE);
    assert!(!expired, "the live jobs have no more time for it");
}

async fn all_asked(
    fixture: &OwnedSourceFixture,
    server: &ThisServer,
    login: &SmallerLogin,
    asked: &[Asked],
    mut waiting: impl AsyncFnMut() -> Result<i64>,
    finds: fn(&Captured) -> Result<bool>,
) -> Vec<Answer> {
    let mut answers = Vec::new();
    for asked in asked {
        answers.push((*asked, Box::pin(one_waiter(fixture, server, login, *asked, &mut waiting, finds)).await));
    }
    answers
}

/// A statement can get its memory between the poll and the question. Then the next poll finds another one. So few processors
/// can also keep a question waiting until its time is over, and like the collector it asks again then. `waiting` counts
/// in a session of the scene who waits, so an error says whether the scene or the question was wrong.
async fn one_waiter(
    fixture: &OwnedSourceFixture,
    server: &ThisServer,
    login: &SmallerLogin,
    (id, polled): Asked,
    waiting: &mut impl AsyncFnMut() -> Result<i64>,
    finds: fn(&Captured) -> Result<bool>,
) -> Result<(usize, Vec<String>)> {
    let recipe = crate::mssql::recipes::declarations().into_iter().find(|recipe| recipe.id == id).unwrap();
    let mut last = culprit_model::Error::invalid("never tried");
    // How many of the scene waited before and after each poll that saw none of them.
    let mut unseen = Vec::new();
    for tries in 1..=TRIES * 3 {
        let mut captures = OwnedCaptures::new(fixture.provider())?;
        let before = waiting().await?;
        let found = Box::pin(question(&mut captures, &recipe, Some(server), polled, &Value::Null)).await;
        let (subject, selection) = match found {
            Ok(question) => question,
            Err(error) => {
                unseen.push([before, waiting().await?]);
                last = culprit_model::Error::invalid(format!(
                    "{error:?}. So many waited before and after each poll that saw none of them: {unseen:?}"
                ));
                continue;
            }
        };
        let request = CollectionRequest { subject, selection, budget: recipe.budget.clone() };
        let before = waiting().await?;
        let answer = Box::pin(captures.capture_request(request.clone(), &CancellationToken::new())).await;
        let answer = match answer {
            Err(error) if error.code == culprit_model::ErrorCode::Timeout => {
                println!("{id}: question {tries} had no more time while {before} waited");
                last = error;
                continue;
            }
            answer => answer?,
        };
        if finds(&answer)? {
            let whole = answer.source()?;
            return Ok((tries, Box::pin(login.untold(&mut captures, &recipe, request, whole)).await));
        }
        let after = waiting().await?;
        let seen: String = format!("{:?}", answer.records).chars().take(4_000).collect();
        last = culprit_model::Error::invalid(format!(
            "{before} waited before the last question and {after} after it, and its answer has nobody who waits: {seen}"
        ));
    }
    Err(last)
}

fn waits_at_a_gateway(answer: &Captured) -> Result<bool> {
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result })),
        ..
    } = &answer.source()?.observation
    else {
        panic!("the answer about a request that waits to compile")
    };
    let waiting = answer.records.iter().filter_map(|record| match &record.record {
        TelemetryRecord::Operational(row) => Some(row.compiler_gateway_facts().ok()?.waiting_compilers),
        _ => None,
    });
    Ok(result.membership == CompilationAdmissionMembership::Observed && waiting.sum::<u64>() > 0)
}

fn waits_for_a_grant(answer: &Captured) -> Result<bool> {
    let waits = |record: &TelemetryRecord| {
        let TelemetryRecord::Operational(row) = record else { return false };
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = &row.body else {
            return false;
        };
        let waiters = grant.resource_observation.as_ref().and_then(|resource| resource.waiter_count);
        grant.state == ExecutionGrantState::Waiting && waiters.is_some_and(|count| count.get() > 0)
    };
    Ok(answer.records.iter().any(|record| waits(&record.record)))
}

fn show(look: &CompileLook) {
    println!("{:?}", look.gateways);
    for request in &look.requests {
        println!("  {request:?}");
    }
}
