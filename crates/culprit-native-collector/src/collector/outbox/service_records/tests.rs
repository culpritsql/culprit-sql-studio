use crate::collector::{capture::test_capture_admission, outbox::Outbox};
use culprit_collector::{
    ending::{Ended, Ending},
    failing::{Failed, Fate, Stage},
    runs::EndReason,
};
use culprit_model::{Error, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{FailedPiece, FailedStage, OutboxLimits};

#[tokio::test]
async fn a_restart_knows_what_failed_and_how_the_last_run_ended() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let outbox = Outbox::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let records = outbox.records().clone();
    let now = culprit_collector::clock::now().timestamp_millis();
    records.starts(now - 1).await.unwrap();
    records.runs().await.unwrap();
    let fate = records.failed(Failed::new(Stage::Analysis, "sample"), &Error::invalid("odd")).await.unwrap();
    assert!(matches!(fate, Fate::Rests { failures: 1, .. }));
    drop((outbox, records));

    // It was killed, so nobody wrote down why it ended.
    let outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    let records = outbox.records().clone();
    assert!(records.waits(Stage::Analysis, "sample") && !records.waits(Stage::Analysis, "other"));
    records.starts(now).await.unwrap();
    assert_eq!(records.known_runs().starts_within_an_hour(now), 2);
    assert_eq!(records.known_runs().last_end().unwrap().reason, EndReason::Unknown);
    records.runs().await.unwrap();
    let lost = Err::<(), _>(Ended::check(&Err::<(), _>(DeliveryProblem::Fenced.error())).unwrap_err());
    records.ends(&lost).await.unwrap();
    records.went_well(Stage::Analysis, "sample").await.unwrap();
    drop((outbox, records));

    let outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    assert_eq!(outbox.records().known_runs().last_end().unwrap().reason, EndReason::OwnerLost);
    assert!(!outbox.records().waits(Stage::Analysis, "sample"));
}

/// Each piece is told once when it fails and once when it is over, also while the whole stage is broken.
#[tokio::test]
async fn a_piece_is_told_once_however_often_it_fails() {
    let root = tempfile::tempdir().unwrap();
    let outbox =
        Outbox::create(test_capture_admission(), &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    let records = outbox.records();
    for connections in [2, 1] {
        records.reads_connections(connections);
        for _ in 0..2 {
            for piece in ["a", "b", "c"] {
                let failed = Failed { connection: Some("orders"), ..Failed::new(Stage::Questions, piece) };
                records.failed(failed, &Error::invalid("odd")).await.unwrap();
            }
        }
        let now = culprit_collector::clock::now().timestamp_millis();
        assert_eq!(records.failing().broken(Stage::Questions, now).is_some(), connections == 1);
        let told = records.take_untold().into_iter().map(|work| work.piece).collect::<Vec<_>>();
        assert_eq!(told, if connections == 2 { vec!["a", "b", "c"] } else { vec![] });
    }
    let last = Failed { is_final: true, ..Failed::new(Stage::Delivery, "range") };
    records.failed(last, &Error::invalid("odd")).await.unwrap();
    let told = records.take_untold().into_iter().map(|work| (work.piece, work.given_up)).collect::<Vec<_>>();
    assert_eq!(told, [("range".to_owned(), true)]);
}

/// `culprit collect outbox status` reads the file beside the collector that writes it.
#[tokio::test]
async fn the_status_of_a_running_outbox_names_what_failed_and_nothing_else() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let outbox = Outbox::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let failed_work = || async { Outbox::inspect(&path, 50, None).await.unwrap().failed_work };
    assert_eq!(failed_work().await, []);

    let records = outbox.records();
    let odd = || Error::invalid("odd");
    let last = Failed { is_final: true, ..Failed::new(Stage::Questions, "question") };
    records.failed(last, &locate_error!(odd(), "test.question")).await.unwrap();
    records.failed(Failed::new(Stage::Analysis, "sample"), &locate_error!(odd(), "test.sample")).await.unwrap();
    let example = |piece: &str, rule: &str| {
        Some(FailedPiece { piece: piece.into(), connection: None, read_at: None, rule: rule.into() })
    };
    let analysis = FailedStage {
        stage: "analysis".into(),
        resting: 1,
        example: example("sample", "test.sample"),
        ..FailedStage::default()
    };
    let questions = FailedStage {
        stage: "questions".into(),
        given_up_today: 1,
        given_up: 1,
        example: example("question", "test.question"),
        ..FailedStage::default()
    };
    assert_eq!(failed_work().await, [analysis, questions.clone()]);
    assert_eq!(outbox.status(50, None).await.unwrap().failed_work, failed_work().await);

    records.went_well(Stage::Analysis, "sample").await.unwrap();
    assert_eq!(failed_work().await, [questions]);
    super::pass(std::time::Duration::from_secs(25 * 60 * 60)).await;
    assert_eq!(failed_work().await, [], "that was yesterday");
    for piece in ["a", "b", "c"] {
        records.failed(Failed::new(Stage::Questions, piece), &locate_error!(odd(), "test.broken")).await.unwrap();
    }
    let broken = failed_work().await;
    assert_eq!((broken.len(), broken[0].broken.as_deref()), (1, Some("test.broken")));
}

#[tokio::test]
async fn a_start_that_failed_leaves_its_place_to_the_next_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let outbox = Outbox::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let now = culprit_collector::clock::now().timestamp_millis();
    let refused = Err::<(), _>(locate_error!(Error::invalid("odd"), "test.start.refused"));
    let other = Err::<(), _>(locate_error!(Error::invalid("odd"), "test.start.other"));
    outbox.records().starts(now - 1).await.unwrap();
    outbox.records().step(true, refused).await.unwrap_err();
    // Somebody ran a command with a fixed amount of work in between. It is no start of the service.
    outbox.records().step(false, other).await.unwrap_err();
    outbox.records().step(true, Ok(())).await.unwrap();
    drop(outbox);

    let outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    outbox.records().starts(now).await.unwrap();
    let runs = outbox.records().known_runs();
    let end = runs.last_end().unwrap();
    assert_eq!((end.reason, end.rule.as_deref()), (EndReason::StartUnfinished, Some("test.start.refused")));
}

/// The same turn, once in a service and once in a run with a fixed amount of work.
#[tokio::test]
async fn a_turn_that_fails_ends_only_what_somebody_waits_for() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let outbox = Outbox::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let records = outbox.records();
    let odd = || -> Result<u8> { Err(Error::invalid("odd")) };
    assert_eq!(records.turn(Stage::Search, true, odd()).await.unwrap(), None);
    assert!(records.waits(Stage::Search, "search"));
    assert_eq!(records.take_untold().len(), 1);
    assert_eq!(records.turn(Stage::Search, true, Ok(7)).await.unwrap(), Some(7));
    assert!(!records.waits(Stage::Search, "search"));
    let finite = records.turn(Stage::Search, false, odd()).await.unwrap_err();
    assert_eq!(finite.ending(), None);
    assert!(!records.waits(Stage::Search, "search"), "whoever waits for it hears of it");
    let lost = records.turn::<u8>(Stage::Search, true, Err(DeliveryProblem::Fenced.error())).await.unwrap_err();
    assert_eq!(lost.ending(), Some(Ending::OwnerLost));
}
