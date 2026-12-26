use super::{super::tests::*, *};
use culprit_model::{
    ledger::{Covered, LedgerMeasure},
    workload::family::StatementId,
};

fn of_hour(page: &HourPage, key: &LedgerKey) -> Reading {
    read(Some(Page::of_hour(page, key.measure)), Some("first"), key)
}

fn reading(page: &HourPage, name: &str, measure: LedgerMeasure) -> Reading {
    of_hour(page, &key(name, measure))
}

fn lost(least: LedgerValue) -> Reading {
    Reading::Read { least, most: least.size(), rest: Rest::Lost }
}

#[test]
fn a_whole_hour_is_known_and_a_part_of_it_is_a_lower_limit() {
    let entries = [(key("a", LOCKS), sum(5.0)), (key("a", AT_ONCE), highest(6.0))];
    let whole = page(1, Covered::whole(), &entries);
    assert_eq!(reading(&whole, "a", LOCKS), Reading::known(sum(5.0)));
    assert_eq!(reading(&whole, "a", AT_ONCE), Reading::known(highest(6.0)));
    // Everything was read and nothing left out, so nothing happened.
    assert_eq!(reading(&whole, "b", LOCKS), Reading::known(sum(0.0)));

    let half = page(1, part(0, 1800), &entries);
    let skipped = HourPage { skipped: true, ..whole.clone() };
    let skipped_half = HourPage { skipped: true, ..half.clone() };
    for page in [half, skipped_half] {
        assert_eq!(reading(&page, "a", LOCKS), Reading::at_least(sum(5.0)));
        assert_eq!(reading(&page, "b", LOCKS), Reading::at_least(sum(0.0)));
    }
    // No later read brings the part that was skipped.
    assert_eq!(reading(&skipped, "a", LOCKS), lost(sum(5.0)));
    assert_eq!(reading(&skipped, "b", LOCKS), lost(sum(0.0)));
    let removed = page(1, Covered::whole(), &[(key("a", LOCKS), sum_at_least(5.0))]);
    assert_eq!(reading(&removed, "a", LOCKS), lost(sum_at_least(5.0)));
    assert_eq!(reading(&removed, "b", LOCKS), Reading::known(sum(0.0)));
    let removed_in_half = HourPage { covered: part(0, 1800), ..removed };
    assert_eq!(reading(&removed_in_half, "a", LOCKS), Reading::at_least(sum_at_least(5.0)));
}

#[test]
fn what_was_left_out_is_an_upper_limit() {
    let mut hour = page(1, Covered::whole(), &[(key("a", LOCKS), sum(5.0)), (key("a", AT_ONCE), highest(6.0))]);
    left_out(&mut hour, LOCKS, sum(3.0));
    left_out(&mut hour, AT_ONCE, highest(4.0));
    assert_eq!(reading(&hour, "a", LOCKS), Reading::known(sum(5.0)));
    assert_eq!(
        (reading(&hour, "b", LOCKS), reading(&hour, "a", AT_ONCE)),
        (between(0.0, 3.0), Reading::known(highest(6.0)))
    );
    // Another part of the hour can have left it out with a higher value.
    left_out(&mut hour, AT_ONCE, highest(7.0));
    let higher = Reading::Read { least: highest(6.0), most: 7.0, rest: Rest::Nothing };
    assert_eq!(reading(&hour, "a", AT_ONCE), higher);
    hour.covered = part(0, 60);
    assert_eq!(reading(&hour, "b", LOCKS), Reading::Read { least: sum(0.0), most: 3.0, rest: Rest::ToCome });
}

#[test]
fn who_caused_a_number_cannot_have_caused_more_than_all_of_it() {
    let by = |name: &str| LedgerKey { by: Some(thing(name)), ..key("a", LOCKS) };
    let hour = page(1, Covered::whole(), &[(key("a", LOCKS), sum(5.0)), (by("x"), sum(4.0))]);
    let of = |name| of_hour(&hour, &by(name));
    assert_eq!((of("x"), of("y")), (Reading::known(sum(4.0)), between(0.0, 5.0)));
}

#[test]
fn an_unread_number_says_why() {
    let mut hour = page(1, Covered::whole(), &[(key("a", LOCKS), sum(5.0))]);
    let unread = |page: Option<&HourPage>, epoch, name, measure| match read(
        page.map(|page| Page::of_hour(page, measure)),
        Some(epoch),
        &key(name, measure),
    ) {
        Reading::NotRead(why) => why,
        read => panic!("{read:?}"),
    };
    assert_eq!(unread(None, "first", "a", LOCKS), NotRead::NoPage);
    assert_eq!(unread(Some(&hour), "second", "a", LOCKS), NotRead::EarlierEpoch);
    // Nothing used isn't what a missing level means.
    assert_eq!(unread(Some(&hour), "first", "a", USED), NotRead::NotMeasured);
    hour.measured.clear();
    assert_eq!(unread(Some(&hour), "first", "a", LOCKS), NotRead::NotMeasured);
}

#[test]
fn several_sources_prove_together_what_each_of_them_proves() {
    const UNREAD: Reading = Reading::NotRead(NotRead::NoPage);
    let (known, at_least) = (Reading::known, Reading::at_least);
    let open = |least, most| Reading::Read { least, most, rest: Rest::ToCome };
    let level = |last| LedgerValue::Level { first: 1.0, last, lowest: 1.0, highest: last, limit: None };
    let cases = [
        (known(sum(5.0)), known(sum(2.0)), known(sum(7.0))),
        (known(sum(5.0)), at_least(sum(2.0)), at_least(sum(7.0))),
        (known(sum(5.0)), between(1.0, 2.0), between(6.0, 7.0)),
        (at_least(sum(5.0)), between(0.0, 2.0), open(sum(5.0), 7.0)),
        (known(sum(5.0)), UNREAD, at_least(sum(5.0))),
        (at_least(sum(5.0)), UNREAD, at_least(sum(5.0))),
        (lost(sum(5.0)), UNREAD, at_least(sum(5.0))),
        (lost(sum(5.0)), known(sum(2.0)), lost(sum(7.0))),
        (lost(sum(5.0)), at_least(sum(2.0)), at_least(sum(7.0))),
        (between(0.0, 5.0), UNREAD, open(sum(0.0), 5.0)),
        (UNREAD, UNREAD, UNREAD),
        (known(highest(5.0)), known(highest(2.0)), known(highest(5.0))),
        (known(highest(5.0)), UNREAD, at_least(highest(5.0))),
        (known(level(5.0)), UNREAD, known(level(5.0))),
        (lost(level(5.0)), UNREAD, lost(level(5.0))),
        (lost(level(5.0)), known(level(4.0)), known(level(5.0))),
        (lost(level(5.0)), at_least(level(4.0)), at_least(level(5.0))),
        (known(level(5.0)), known(level(4.0)), known(level(5.0))),
    ];
    for (one, other, expected) in cases {
        assert_eq!(together([one, other].into_iter()), expected, "{one:?} and {other:?}");
        assert_eq!(together([other, one].into_iter()), expected, "{other:?} and {one:?}");
    }
    assert_eq!(together(std::iter::empty()), UNREAD);
}

/// One hour with 100 of the known text, 30 without a text and 7 of another text with the same hash.
fn shared_hash() -> HourPage {
    let entries = [
        (statement(with_text("SELECT 1")), sum(100.0)),
        (statement(hash_only()), sum(30.0)),
        (statement(with_text("SELECT 2")), sum(7.0)),
    ];
    page(1, Covered::whole(), &entries)
}

#[test]
fn work_without_a_text_can_belong_to_every_statement_with_its_hash() {
    let hour = shared_hash();
    let of = |id| of_hour(&hour, &statement(id));
    assert_eq!(of(with_text("SELECT 1")), between(100.0, 130.0));
    // This one didn't run, or it's the one without a text.
    assert_eq!(of(with_text("SELECT 3")), between(0.0, 30.0));
    assert_eq!(of(hash_only()), between(30.0, 137.0));
    let elsewhere = StatementId::HashOnly { hash: "0B".into(), schema: None };
    assert_eq!(of(elsewhere), Reading::known(sum(0.0)));
}

#[test]
fn digests_of_other_text_rules_are_compared_by_their_hash_alone() {
    for text_rules in [Some(OTHER_RULES), None] {
        let hour = HourPage { text_rules, ..shared_hash() };
        let of = |id| of_hour(&hour, &statement(id));
        assert_eq!(of(with_text("SELECT 3")), between(0.0, 137.0));
        assert_eq!(of(with_text("SELECT 1")), between(100.0, 137.0));
    }
}

#[test]
fn work_that_nobody_can_name_can_belong_to_a_listed_statement() {
    let listed = statement(with_text("SELECT 1"));
    let mut hour = page(1, Covered::whole(), &[(listed.clone(), sum(100.0)), (key("a", LOCKS), sum(5.0))]);
    let left = LeftOut { subjects: 9, value: sum(40.0), highest: 12.0, unidentified: sum(10.0) };
    hour.left_out.insert(LOCKS, left);
    assert_eq!(of_hour(&hour, &listed), between(100.0, 110.0));
    let other = statement(with_text("SELECT 2"));
    // It can be the largest one that has a name, and all without a name can be parts of it.
    assert_eq!(of_hour(&hour, &other), between(0.0, 22.0));
    hour.left_out.insert(LOCKS, LeftOut { highest: 35.0, ..left });
    assert_eq!(of_hour(&hour, &other), between(0.0, 40.0));
    assert_eq!(of_hour(&hour, &key("a", LOCKS)), Reading::known(sum(5.0)), "it isn't a statement");
    // With other digests, the statement itself can be among those that were left out.
    hour.text_rules = Some(OTHER_RULES);
    assert_eq!(of_hour(&hour, &listed), between(100.0, 140.0));
    assert_eq!(of_hour(&hour, &key("a", LOCKS)), Reading::known(sum(5.0)));
}

#[test]
fn a_sum_that_a_part_of_the_hour_left_out_can_be_larger_by_the_largest_left_out_one() {
    let listed = statement(with_text("SELECT 1"));
    let mut hour = page(1, Covered::whole(), &[(listed.clone(), sum(100.0)), (key("a", LOCKS), sum(5.0))]);
    let left = LeftOut { subjects: 9, value: sum(40.0), highest: 12.0, unidentified: sum(10.0) };
    hour.left_out.insert(LOCKS, left);
    hour.partly_listed = [listed.clone(), key("a", LOCKS)].into();
    assert_eq!(of_hour(&hour, &listed), between(100.0, 122.0));
    assert_eq!(of_hour(&hour, &key("a", LOCKS)), between(5.0, 27.0));
    // The statement goes on under another ID.
    let later = with_text("SELECT 2");
    hour.followed = [(with_text("SELECT 1"), FollowedAs::Statement { id: later.clone() })].into();
    assert_eq!(of_hour(&hour, &statement(later)), between(100.0, 122.0));
    hour.left_out.insert(LOCKS, LeftOut { value: sum_at_least(40.0), ..left });
    assert_eq!(of_hour(&hour, &key("a", LOCKS)), Reading::Read { least: sum(5.0), most: 27.0, rest: Rest::Lost });
}

#[test]
fn what_nobody_knows_of_the_left_out_ones_is_no_zero() {
    let listed = statement(with_text("SELECT 1"));
    let other = statement(with_text("SELECT 2"));
    let mut hour = page(1, Covered::whole(), &[(listed.clone(), sum(100.0)), (key("a", LOCKS), sum(5.0))]);
    let nothing = LeftOut { subjects: 1, value: sum_at_least(0.0), highest: 0.0, unidentified: sum(0.0) };
    hour.left_out.insert(LOCKS, nothing);
    assert_eq!(of_hour(&hour, &other), lost(sum(0.0)));
    assert_eq!(of_hour(&hour, &listed), Reading::known(sum(100.0)), "all of them have a name, and it has another one");
    hour.left_out.insert(LOCKS, LeftOut { unidentified: sum_at_least(0.0), ..nothing });
    assert_eq!(of_hour(&hour, &listed), lost(sum(100.0)));
    assert_eq!(of_hour(&hour, &key("a", LOCKS)), Reading::known(sum(5.0)), "it isn't a statement");
}

#[test]
fn an_error_of_a_statement_without_a_text_can_be_of_every_statement_with_its_hash() {
    let error = |code: &str, id| LedgerKey {
        subject: CauseSubject::Error { code: code.into(), statement: Some(id) },
        ..statement(hash_only())
    };
    let entries = [(error("1205", hash_only()), sum(3.0)), (error("8152", hash_only()), sum(5.0))];
    let hour = page(1, Covered::whole(), &entries);
    assert_eq!(of_hour(&hour, &error("1205", with_text("SELECT 1"))), between(0.0, 3.0));
}

#[test]
fn a_limit_that_nobody_measured_is_not_far_away() {
    use LedgerMeasure::{SecondsAtLimit, SecondsNearLimit, SecondsRead};
    let mut hour = page(1, part(0, 3_000), &[(key("cpu", SecondsRead), sum(3_000.0))]);
    hour.entries.insert(key("cpu", SecondsNearLimit), sum(600.0));
    hour.measured = [SecondsRead, SecondsNearLimit, SecondsAtLimit].into();
    assert_eq!(reading(&hour, "cpu", SecondsNearLimit), Reading::at_least(sum(600.0)));
    assert_eq!(reading(&hour, "cpu", SecondsAtLimit), Reading::at_least(sum(0.0)));
    for measure in [SecondsNearLimit, SecondsAtLimit] {
        assert_eq!(reading(&hour, "log", measure), Reading::NotRead(NotRead::NotMeasured));
    }
}
