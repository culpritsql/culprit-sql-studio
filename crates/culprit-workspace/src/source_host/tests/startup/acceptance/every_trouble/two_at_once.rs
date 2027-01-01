//! An application has one user for all its queries. Two of them run for long at the same time.
use super::{at_the_wire::collected, *};
use crate::source_host::tests::product_read;

#[tokio::test(start_paused = true)]
async fn two_long_queries_of_one_clickhouse_user_have_an_incident_each_and_the_end_of_one_ends_only_its_own() {
    let trouble = clickhouse::two_long_requests();
    let title = trouble.title;
    let collected = collected(&CLICKHOUSE, trouble).await;
    assert_eq!(collected.problems, [""; 0]);
    let pages = collected.pages().await;
    let incidents = answers(&pages).into_iter().filter(|answer| answer.kind == DerivedAnswerKind::Incident);
    let mut told: Vec<_> = incidents
        .map(|answer| {
            assert!(answer.title.starts_with(title), "{}", list(&pages));
            // The app and the JSON have the query too, so whoever asks from there finds the right one.
            let opened = serde_json::to_string(&product_read::opened(&pages, answer)).unwrap();
            let named: Vec<_> = clickhouse::ENDS_AND_GOES_ON.into_iter().filter(|id| opened.contains(id)).collect();
            (named, answer.is_open, product_read::all_said(&pages, answer))
        })
        .collect();
    told.sort_by_key(|(_, is_open, _)| *is_open);
    let [ends, goes_on] = clickhouse::ENDS_AND_GOES_ON;
    for (named, _, says) in &told {
        assert!(named.iter().all(|id| says.contains(&format!("Query {id}"))), "{named:?}: {says}");
    }
    let found: Vec<_> = told.iter().map(|(named, is_open, _)| (named.as_slice(), *is_open)).collect();
    let said: Vec<_> = told.iter().map(|(.., says)| says.as_str()).collect();
    assert_eq!(found, [(&[ends][..], false), (&[goes_on][..], true)], "{}", said.join("\n\n"));
}
