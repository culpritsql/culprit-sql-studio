//! Sessions that wait for a page in memory.
use super::*;
use culprit_protocol::blocking::Contended;

/// Many sessions want the same page for a moment, and the polls see it five times. Who waits for a page may change it
/// itself, and another object can have the page next time, so neither is blamed.
#[tokio::test(start_paused = true)]
pub(super) async fn a_crowd_at_one_page_is_one_case_with_every_sample_and_blames_nobody_who_waits() {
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
    assert!(blames_nothing(&case), "{case:?}");
    let pages = collector.told_about(SHOP, 1).await;
    let (answer, case) = only_case(&pages);
    let first = &case.case.participants.shared_waits[0];
    assert!(matches!(&first.waited_for, Contended::Resource(one) if one.native.id == page), "{first:#?}");
    let by_type = first.by_type.iter().map(|one| (one.wait_type.as_str(), one.waiters));
    assert_eq!(by_type.collect::<BTreeMap<_, _>>(), [("PAGELATCH_EX", 7), ("PAGELATCH_SH", 11)].into());
    assert_eq!(answer.status, DerivedAttributionStatus::Unestablished);
    const HEADLINE: &str = "What was recorded doesn't show who or what is responsible.";
    assert_eq!(answer.headline.as_deref(), Some(HEADLINE));
    let printed = printed(&pages);
    for said in [HEADLINE, page, "In all of these samples together, 36 requests waited for it."] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
}

/// All databases of an elastic pool share tempdb, so a session of another one can hold a page of it. The login of the shop
/// doesn't see that session. SQL Server names its number and no more, although the poll of its own database shows it.
#[tokio::test(start_paused = true)]
async fn a_page_of_tempdb_that_another_database_of_the_pool_holds_is_one_case_with_its_number_and_all_who_wait() {
    const PAGE: &str = "2:1:4144";
    let [_, invoices, ..] = SMALLER_ONES;
    let chain =
        |members: Vec<Member>| vec![Chain { seen_by: 1, members, holder: Holder::Gone, object: "dbo.stock_days" }];
    let mut shop = Server::new(SHOP, vec![]);
    let state = State::WaitsFor { session: 99, kind: "PAGELATCH_EX", resource: PAGE };
    shop.chains = chain([72, 73, 74].map(|session| Member { state, ..waits_for(session, 99, CLOSES_DAYS) }).into());
    let mut store = Server::new("store", vec![]);
    store.chains = chain(vec![runs(99, invoices)]);
    let collector = Collector::with(vec![(shop, "pool"), (store, "pool")], None).await;
    works(&collector, 300).await;

    let pages = collector.told_about(SHOP, 1).await;
    let case = names_only_the_number_of_session_99(&pages, 3);
    let [shared] = case.case.participants.shared_waits.as_slice() else { panic!("one page: {case:#?}") };
    let by_type = shared.by_type.iter().map(|one| (one.wait_type.as_str(), one.waiters)).collect::<Vec<_>>();
    assert_eq!(by_type, [("PAGELATCH_EX", 3)]);
    let printed = printed(&pages);
    assert!(printed.contains(PAGE) && !printed.contains("dbo.invoices"), "{printed}");
    let of_the_store = collector.told_about("store", 1).await;
    assert!(answers(&of_the_store).is_empty(), "nobody waits there: {}", list(&of_the_store));
}
