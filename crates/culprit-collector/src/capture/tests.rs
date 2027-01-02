use super::{
    scripted::{Samples, Script, sample, source},
    *,
};
use culprit_model::error::{ExpectedValue, FoundValue, RefusedAnswer};
use culprit_protocol::CollectionBudget;
use serde_json::{Value, json};

/// What the files of a capture say about it.
async fn saved_by(script: Script) -> Value {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("capture");
    let request = CollectionBudget::default();
    // Its result says the same as its files, and only they outlive the collector.
    let _ =
        collect_once::<Samples>(&SourceGate::default(), &script, request, &directory, &CancellationToken::new()).await;
    serde_json::from_slice(&std::fs::read(directory.join("manifest.json")).unwrap()).unwrap()
}
fn complete() -> Script {
    Script { description: Ok(source()), samples: Ok(vec![sample(1)]), shutdown: SourceShutdown::Quiescent }
}

/// After a failover or a lost connection, somebody has to know whether the server could still be at work.
#[tokio::test]
async fn a_read_that_stopped_says_whether_its_last_statement_has_ended() {
    for (shutdown, has_ended) in [(SourceShutdown::Quiescent, true), (SourceShutdown::Unconfirmed, false)] {
        let samples = Err(CollectionStop::SourceUnavailable.error());
        let saved = saved_by(Script { samples, shutdown, ..complete() }).await;
        assert_eq!(saved["stopped_read"]["stop_confirmed"], json!(has_ended), "{shutdown:?}");
        assert_eq!(saved["stopped_read"]["stream"], "resource-samples", "{shutdown:?}");
    }
}

#[tokio::test]
async fn a_read_that_ended_because_of_an_answer_says_which_one_and_any_other_invents_none() {
    let answer = RefusedAnswer::column("sample_time", ExpectedValue::Text, FoundValue::Null);
    let failed = || CollectionStop::InvalidPage.error();
    let of = |description| saved_by(Script { description, ..complete() });
    let refused = of(Err(failed().with_refused_answer(answer.clone()))).await;
    assert_eq!(refused["stopped_read"]["refused"], serde_json::to_value(&answer).unwrap());
    // The source said nothing about its read, so nobody knows more than that it failed.
    assert!(of(Err(failed())).await["stopped_read"].is_null());
    let whole = of(Ok(source())).await;
    assert_eq!((&whole["status"]["state"], &whole["stopped_read"]), (&json!("complete"), &Value::Null));
}
