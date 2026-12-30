//! Every read of the table on a real server, once. A statement that the server can't run fails here in every live job, so
//! neither a new read nor a changed one needs a live test of its own to show that its SQL works.
use super::{
    super::telemetry_routes::recorded::{sources, statements_for},
    questions::{question, this_server},
    *,
};
use chrono::{TimeDelta, Utc};
use culprit_model::SourceState;
use culprit_mssql_provider::native_test_support::{
    OwnedSourceFixture, ask, finish_case, release_and_database, scripted::recorded::Sent,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

/// The live jobs have only a few minutes for everything.
const A_MINUTE: Duration = Duration::from_secs(60);

/// What this server can't answer, with a part of the statement and the reason. The server says so, and any other failure
/// is one of the statement. What only Azure answers needs no line here, because the declaration of its read says so.
const NEEDS_MORE: [(&str, &str); 0] = [];

/// A source of a read that has nothing on this server, and why.
const NOT_HERE: [(&str, &str); 0] = [];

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
        match NEEDS_MORE.iter().find(|(part, _)| sent.sql.contains(part)) {
            Some((part, _)) => _ = needed.insert(*part),
            None => wrong.push(format!("{reads:?} can't ask this: {error:?}\n{}", sent.sql)),
        }
    }
    println!("release {release} answered {} statements in {:.1} s", statements.len(), started.elapsed().as_secs_f32());
    assert!(!statements.is_empty() && wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    for (part, why) in NEEDS_MORE {
        assert!(needed.contains(part), "this server answers it now, so the reason is wrong: {part}: {why}");
    }
    assert!(started.elapsed() < A_MINUTE, "the live jobs have no more than a minute for it");
}

/// The same reads as the host opens them, with the subject, the period and the rows of this server. Those that ask about one
/// request need an incident, and live tests of their own make it. Their statements are in the test above.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn every_read_that_needs_no_incident_gets_an_answer_that_the_collector_keeps() {
    let cancellation = CancellationToken::new();
    let fixture = OwnedSourceFixture::open("culprit-every-read").await.expect("the owned SQL Server");
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let (mut answered, mut wrong, mut needed) = (0, Vec::new(), BTreeSet::new());
    let started = tokio::time::Instant::now();
    let (expired, ()) = finish_case(started + A_MINUTE, &cancellation, async {
        let mut captures = OwnedCaptures::new(fixture.provider()).unwrap();
        for recipe in crate::mssql::recipes::declarations() {
            let asked = Box::pin(question(&mut captures, &recipe, Some(&server), &last_hour())).await;
            let Ok((subject, selection)) = asked else {
                println!("{} needs an incident", recipe.id);
                continue;
            };
            let request = CollectionRequest { subject, selection, budget: recipe.budget.clone() };
            let captured = match Box::pin(captures.capture_request(request, &cancellation)).await {
                Ok(captured) => captured,
                Err(error) => {
                    wrong.push(format!("{} has no answer: {error:?}", recipe.id));
                    // Its session can still have a statement, so the next read gets another one.
                    captures = OwnedCaptures::new(fixture.provider()).unwrap();
                    continue;
                }
            };
            answered += 1;
            for (source, coverage) in sources(captured.source().unwrap()) {
                if coverage.is_none_or(|coverage| coverage.state != SourceState::Unavailable) {
                    continue;
                }
                match NOT_HERE.iter().find(|(known, _)| *known == source) {
                    Some((known, _)) => _ = needed.insert(*known),
                    None => wrong.push(format!("{} has nothing from {source}: {coverage:?}", recipe.id)),
                }
            }
        }
    })
    .await;
    println!("{answered} reads answered in {:.1} s", started.elapsed().as_secs_f32());
    assert!(answered > 0 && wrong.is_empty(), "{} failed:\n\n{}", wrong.len(), wrong.join("\n\n"));
    for (source, why) in NOT_HERE {
        assert!(needed.contains(source), "this server has it now, so the reason is wrong: {source}: {why}");
    }
    assert!(!expired, "the live jobs have no more than a minute for it");
}

/// Query Store has closed the hour before this one.
fn last_hour() -> Value {
    let at = |hours_ago| (Utc::now() - TimeDelta::hours(hours_ago)).format("%Y-%m-%dT%H:00:00Z").to_string();
    json!({"window": [at(1), at(0)]})
}
