//! What the scripted servers answer when the driver asks them every read that a schedule can have, and the question about
//! the run that a trouble leads to.
use super::{Answers, MINUTE, ONE_RUN, Scripted, Trouble, troubles};
use crate::{Capture, CaptureSelection, ClickHouseProvider, OperationalCapture};
use culprit_protocol::{CollectionBudget, CollectionTarget, SourceShutdown, connection::ConnectionSpec};
use culprit_read::scripted_trouble::{Clock, Moment, Running, ServerTime};
use std::{collections::BTreeMap, mem, sync::Arc, time::SystemTime};

/// In the middle of its trouble. Gives what went wrong, and what the server answered.
async fn asks(trouble: Trouble) -> (Vec<String>, Answers) {
    let lasts_from = ServerTime::from(SystemTime::now()) - 10 * MINUTE;
    let clock: Clock =
        Arc::new(move || Moment { now: SystemTime::now().into(), lasts_from, over_from: lasts_from + 60 * MINUTE });
    let options = trouble.options.iter().map(|(name, value)| ((*name).to_owned(), value.clone())).collect();
    let asks = trouble.asks.contains(&ONE_RUN);
    let running = (trouble.start)(clock).await;
    let mut wrong = vec![];
    if let Err(error) = reads(&running, options, asks).await {
        wrong.push(format!("{error:?}"));
    }
    wrong.extend(running.unknown.all().into_iter().map(|sql| format!("no answer to {sql}")));
    let answered = mem::take(&mut *running.server.downcast_ref::<Scripted>().unwrap().answered.lock().unwrap());
    (wrong, answered)
}

async fn reads(running: &Running, options: BTreeMap<String, String>, asks: bool) -> culprit_model::Result<()> {
    let provider = ClickHouseProvider::new(&ConnectionSpec {
        engine: Some(culprit_clickhouse_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(running.port),
        user: Some("monitor".into()),
        password: Some("made up".into()),
        database: Some("shop".into()),
        options,
        ..Default::default()
    })?;
    let (node, _) = provider.discover_node(&CollectionBudget::default()).await?;
    for selection in [CaptureSelection::Node(node), CaptureSelection::Activity(None)] {
        read(&provider, selection).await?;
    }
    let Capture::Operational(read_now) = read(&provider, CaptureSelection::Operational(None)).await? else {
        panic!("the health of a database")
    };
    if asks {
        read(&provider, about_the_run(read_now)).await?;
    }
    Ok(())
}

async fn read(provider: &ClickHouseProvider, selection: CaptureSelection) -> culprit_model::Result<Capture> {
    let mut reader = provider.capture_reader(selection, &CollectionBudget::default(), None)?;
    let capture = reader.observe().await?;
    assert!(reader.verify().await?, "it was the same server until the end");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    Ok(capture)
}

fn about_the_run(read: OperationalCapture) -> CaptureSelection {
    let CollectionTarget::Database(target) = &read.target else { panic!("{:?}", read.target) };
    let facts = read.records.into_iter().map(|record| record.into_parts().2);
    let question = facts.filter_map(|fact| fact.observation()?.execution_lookup(target)).next();
    CaptureSelection::Operational(Some(Box::new(question.expect("a run that shows the trouble"))))
}

/// The rows of all of them for each statement that has any.
pub(crate) async fn all_answers() -> Answers {
    let mut all = Answers::new();
    for trouble in troubles() {
        let (wrong, answers) = asks(trouble).await;
        assert!(wrong.is_empty(), "{wrong:#?}");
        for (sql, (values, rows)) in answers.into_iter().filter(|(_, (_, rows))| !rows.is_empty()) {
            all.entry(sql).or_insert((values, vec![])).1.extend(rows);
        }
    }
    all
}

/// The test of the whole collector takes minutes, so a statement without an answer shows here first.
#[tokio::test]
async fn the_driver_gets_an_answer_from_each_server_to_every_read_that_a_schedule_can_have() {
    let mut wrong = vec![];
    for trouble in troubles() {
        let kind = trouble.kind;
        let (problems, _) = asks(trouble).await;
        wrong.extend(problems.into_iter().map(|problem| format!("{kind}: {problem}")));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
