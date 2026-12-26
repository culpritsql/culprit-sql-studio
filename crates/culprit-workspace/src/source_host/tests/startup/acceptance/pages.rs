//! Sessions that wait for a page in memory.
use super::*;

/// Many sessions want the same page for a moment, and the polls see it five times. Who waits for a page may change it
/// itself, and another object can have the page next time, so neither is blamed.
#[tokio::test(start_paused = true)]
async fn a_crowd_at_one_page_is_one_case_with_every_sample_and_blames_nobody_who_waits() {
    let page = "7:1:4144";
    let crowd = |readers: i64, writers: i64| {
        let kinds = [("PAGELATCH_SH", readers), ("PAGELATCH_EX", writers)];
        let kinds = kinds.into_iter().flat_map(|(kind, count)| std::iter::repeat_n(kind, count as usize));
        let wait = |(at, kind): (usize, &'static str)| Wait {
            session: 201 + at as i64,
            kind,
            page,
            ms: OVER_THE_LIMIT_MS,
            has_statement: true,
            owner: Owner::Nobody,
        };
        kinds.enumerate().map(wait).collect::<Vec<_>>()
    };
    let polls = vec![crowd(11, 7), vec![], crowd(3, 2), crowd(4, 1), vec![], crowd(0, 4), crowd(2, 2)];
    let collector = collected(Server::new(SHOP, polls), UNTIL_THE_HOUR_IS_READ).await;

    let case = incident(&collector, "Page-wait").await;
    let said = claims(&case);
    assert!(said.contains(&seen_in(5, 7, 18)), "{said}");
    assert!(said.contains("In all of these samples together, 36 requests waited for it."), "{said}");
    let shared = parsed(&case, "SharedWaits");
    let first = &shared[0];
    let waited_for = &first["waited_for"];
    assert_eq!(
        (&waited_for["kind"], &waited_for["data"]["native"]["id"]),
        (&"resource".into(), &page.into()),
        "{shared:#}"
    );
    let by_type = first["by_type"].as_array().unwrap().iter();
    let by_type = by_type.map(|one| (one["wait_type"].as_str().unwrap(), one["waiters"].as_u64().unwrap()));
    assert_eq!(by_type.collect::<BTreeMap<_, _>>(), [("PAGELATCH_EX", 7), ("PAGELATCH_SH", 11)].into());
    assert!(blames_nothing(&case), "{case:?}");
    let pages = collector.told_about(SHOP, 1).await;
    let [answer] = answers(&pages)[..] else { panic!("one page, one case") };
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished);
}
