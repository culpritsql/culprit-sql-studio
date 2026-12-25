use crate::collector::{capture::test_capture_admission, outbox::Outbox};
use culprit_collector::{
    ending::{Ended, Ending},
    failing::{Failed, Fate, Stage},
};
use culprit_model::{Error, Result, error_detail::DeliveryProblem};
use culprit_protocol::OutboxLimits;

#[tokio::test]
async fn a_restart_knows_what_failed() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("outbox");
    let outbox = Outbox::create(test_capture_admission(), &path, OutboxLimits::default()).unwrap();
    let records = outbox.records().clone();
    let fate = records.failed(Failed::new(Stage::Analysis, "sample"), &Error::invalid("odd")).await.unwrap();
    assert!(matches!(fate, Fate::Rests { failures: 1, .. }));
    drop((outbox, records));

    let outbox = Outbox::open(test_capture_admission(), &path).unwrap();
    let records = outbox.records().clone();
    assert!(records.waits(Stage::Analysis, "sample") && !records.waits(Stage::Analysis, "other"));
    records.went_well(Stage::Analysis, "sample").await.unwrap();
    drop((outbox, records));

    let outbox = Outbox::open(test_capture_admission(), &path).unwrap();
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
