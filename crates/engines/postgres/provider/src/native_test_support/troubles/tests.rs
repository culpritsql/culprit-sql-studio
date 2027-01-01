use super::*;
use crate::{PostgresProvider, reads::Read};
use culprit_model::Result;
use culprit_protocol::{RecipePurpose, SnapshotScope, SourceShutdown, connection::ConnectionSpec};
use culprit_read::{
    NativeFrozenCapture, NativePagedCapture,
    scripted_trouble::{Moment, ServerTime},
};
use std::{sync::Arc, time::SystemTime};

/// What the server hides from the login on purpose.
const LEAVES_OUT: [(&str, &str); 1] = [("SequenceBoundary", "postgres.sequences")];

/// The test of the whole collector takes minutes, so a statement without an answer shows here first.
#[tokio::test]
async fn the_driver_gets_an_answer_to_every_read_that_a_schedule_can_have() {
    let mut wrong = vec![];
    for trouble in troubles() {
        let lasts_from = ServerTime::from(SystemTime::now()) - 2 * MINUTE;
        let over_from = lasts_from + 60 * MINUTE;
        let clock = move || Moment { now: SystemTime::now().into(), lasts_from, over_from };
        let running = (trouble.start)(Arc::new(clock)).await;
        let provider = PostgresProvider::new(&ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(running.port),
            user: Some("culprit".into()),
            password: Some("made up".into()),
            database: Some("shop".into()),
            options: trouble.options.into_iter().map(|(name, value)| (name.into(), value)).collect(),
            ..Default::default()
        });
        let provider = provider.unwrap();
        // A read that a plan doesn't have is only asked where it shows the trouble.
        let is_asked = |read: &&Read| {
            let declared = read.declared();
            declared.subjects.iter().any(|subject| subject.accepts(&trouble.subject))
                && (declared.purpose == RecipePurpose::Baseline || declared.id == trouble.shown_by)
        };
        for &asked in Read::ALL.iter().filter(is_asked) {
            let id = asked.declared().id;
            let leaves_out = LEAVES_OUT.contains(&(trouble.kind, id));
            match read(&provider, asked, &trouble.subject).await {
                Ok(is_whole) if is_whole != leaves_out => {}
                other => wrong.push(format!("{} asks {id}: {other:?}", trouble.kind)),
            }
        }
        wrong.extend(running.unknown.all().into_iter().map(|sql| format!("{}: no answer to {sql}", trouble.kind)));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Whether it has everything, and its session ended.
async fn read(provider: &PostgresProvider, asked: Read, subject: &CollectionSubject) -> Result<bool> {
    let budget = asked.declared().limit.clone();
    match asked {
        Read::Activity => observed(provider.read_activity(budget, None, None)).await,
        Read::Jobs => observed(provider.read_jobs(budget, None, None)).await,
        Read::NativeFailures => observed(provider.read_server_log(budget, None)).await,
        Read::Page(pages) => whole(provider.read_pages(pages, subject.clone(), budget, None, None)).await,
        _ => panic!("no schedule has {}", asked.declared().id),
    }
}

async fn observed(mut capture: impl NativeFrozenCapture) -> Result<bool> {
    let verified = match capture.observe().await {
        Ok(_) => capture.verify().await,
        Err(error) => Err(error),
    };
    let closed = capture.close().await;
    verified.map(|is_whole| is_whole && closed == SourceShutdown::Quiescent)
}

async fn whole(mut capture: impl NativePagedCapture) -> Result<bool> {
    let read = async {
        capture.describe().await?;
        capture.begin().await?;
        while !capture.next_batch().await?.complete {}
        let recheck = capture.recheck().await?;
        let is_whole =
            |scope: &SnapshotScope| scope.is_whole() && matches!(scope, SnapshotScope::Available { part: None, .. });
        Ok(recheck.unchanged && recheck.scopes.iter().all(is_whole))
    };
    let read = read.await;
    let closed = capture.close().await;
    read.map(|is_whole| is_whole && closed == SourceShutdown::Quiescent)
}
