use super::{super::tests::*, *};
use culprit_model::ledger::{Covered, LedgerKey};

#[test]
fn old_hours_get_thinner_before_any_of_them_goes() {
    let size = |hour, subjects| PageSize { hour: UtcHour(hour), source: "made-up".into(), subjects };
    let mut pages = vec![size(3, 40), size(1, 40), size(2, 9)];
    let mut steps = vec![];
    while let Some(saving) = next_saving(&pages) {
        let (page, keep) = match saving {
            Saving::Thin { page, keep } => (page.clone(), Some(keep)),
            Saving::Drop { page } => (page.clone(), None),
        };
        steps.push((page.hour.0, keep));
        match keep {
            Some(keep) => pages.iter_mut().find(|other| **other == page).unwrap().subjects = keep,
            None => pages.retain(|other| *other != page),
        }
    }
    let thinner = [(1, 20), (1, 10), (1, 8), (2, 8), (3, 20), (3, 10), (3, 8)].map(|(hour, keep)| (hour, Some(keep)));
    assert_eq!((&steps[..7], &steps[7..]), (&thinner[..], &[(1, None), (2, None)][..]));
    assert_eq!(next_saving(&[]), None);
}

#[test]
fn the_largest_part_of_any_measure_stays_and_the_rest_is_added_up() {
    let by = LedgerKey { by: Some(thing("x")), ..key("small", LOCKS) };
    let entries = [
        (key("large", LOCKS), sum(90.0)),
        (key("small", LOCKS), sum(6.0)),
        (by, sum(5.0)),
        (key("little", LOCKS), sum_at_least(4.0)),
        // Little of the locks, but the most sessions at once.
        (key("crowd", LOCKS), sum(1.0)),
        (key("crowd", AT_ONCE), highest(9.0)),
        (key("little", AT_ONCE), highest(2.0)),
        (key("small", AT_ONCE), highest(1.0)),
    ];
    let mut page = page(1, Covered::whole(), &entries);
    left_out(&mut page, LOCKS, sum(0.0));
    page.partly_listed = [key("large", LOCKS), key("little", LOCKS)].into();
    assert_eq!(subjects(&page), 4);
    thin(&mut page, 2);
    assert_eq!(page.partly_listed, [key("large", LOCKS)].into());
    let left: Vec<_> = page.entries.keys().cloned().collect();
    assert_eq!(left, [key("crowd", LOCKS), key("crowd", AT_ONCE), key("large", LOCKS)]);
    let out = |measure| (page.left_out[&measure].subjects, page.left_out[&measure].value);
    assert_eq!((out(LOCKS), out(AT_ONCE)), ((3, sum_at_least(10.0)), (2, highest(2.0))));
    assert!(page.is_valid());

    assert_eq!((page.left_out[&LOCKS].highest, page.left_out[&AT_ONCE].highest), (6.0, 2.0));
    assert!(page.left_out.values().all(|left| left.unidentified.size() == 0.0));

    // Another time, what was left out before stays in it.
    thin(&mut page, 1);
    assert_eq!((page.left_out[&LOCKS].subjects, subjects(&page)), (4, 1));
}

/// After a restart, the counters of the server are younger than what is known of most of its indexes.
#[test]
fn the_database_stays_in_a_page_with_larger_numbers() {
    let unread = |subject| LedgerKey { subject, measure: LedgerMeasure::UnreadMinutes, by: None };
    let database = unread(CauseSubject::Database);
    let entries =
        [(database.clone(), highest(5.0)), (unread(thing("a")), highest(900.0)), (unread(thing("b")), highest(800.0))];
    let mut page = page(1, Covered::whole(), &entries);
    thin(&mut page, 2);
    assert_eq!(page.entries.into_keys().collect::<BTreeSet<_>>(), [database, unread(thing("a"))].into());
}

#[test]
fn work_without_a_text_is_still_known_as_such_when_it_is_left_out() {
    let known = StatementId::HashAndText { hash: "0B".into(), schema: None, text_digest: "0".repeat(64) };
    let entries = [(key("large", LOCKS), sum(90.0)), (statement(hash_only()), sum(6.0)), (statement(known), sum(4.0))];
    let mut page = page(1, Covered::whole(), &entries);
    thin(&mut page, 1);
    let left = page.left_out[&LOCKS];
    assert_eq!((left.subjects, left.value, left.highest, left.unidentified), (2, sum(10.0), 6.0, sum(6.0)));
}

#[test]
fn what_matched_goes_with_its_statement() {
    let of = |hash: &str| StatementId::HashAndText { hash: hash.into(), schema: None, text_digest: "0".repeat(64) };
    let (large, small) = (LedgerKey::calls_of(of("0A")), LedgerKey::calls_of(of("0B")));
    let mut page = page(1, Covered::whole(), &[(large, sum(90.0)), (small, sum(6.0))]);
    page.measured.insert(LedgerKey::calls_of(of("0A")).measure);
    let query = culprit_model::Digest::sha256(b"query");
    page.matching_calls = ["0A", "0B"].map(|hash| (of(hash), [(query.clone(), 3.0)].into())).into();
    assert!(page.is_valid());
    thin(&mut page, 1);
    assert!(page.is_valid());
    assert_eq!(page.matching_calls.into_keys().collect::<Vec<_>>(), [of("0A")]);
}
