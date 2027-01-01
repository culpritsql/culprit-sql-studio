use super::*;
use crate::{WaitClass, plan::digest, workload::RecordedWaits};

fn period(native_id: &str) -> RecordedPeriod {
    RecordedPeriod {
        intervals: 1,
        interval: TelemetryInterval {
            native_id: native_id.into(),
            from: "2030-05-06T04:00:00Z".into(),
            until: "2030-05-06T05:00:00Z".into(),
        },
        work: RecordedWork { calls: 2.0, ..RecordedWork::nothing() },
    }
}

fn member(query_id: usize) -> FamilyMember {
    FamilyMember {
        query: NativeQueryIdentity { query_id: query_id.to_string(), qualifiers: BTreeMap::new() },
        object: None,
        object_lookup: None,
        plans: vec![],
        periods: vec![period("71")],
    }
}

fn family() -> StatementFamily {
    StatementFamily {
        id: StatementId::HashAndText { hash: "F1".into(), schema: None, text_digest: digest(b"SELECT 1") },
        basis: FamilyBasis::VerifiedDefinition,
        text_digest: Some(digest(b"SELECT 1")),
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![member(1), member(2)],
        omitted: None,
    }
}

fn valid(change: impl FnOnce(&mut StatementFamily)) -> bool {
    let mut family = family();
    change(&mut family);
    family.is_valid()
}

#[test]
fn a_family_proves_its_basis_and_lists_every_query_and_interval_once() {
    assert!(valid(|_| ()));
    assert!(!valid(|family| family.text_digest = None));
    assert!(!valid(|family| family.text_digest = Some("SELECT 1".into())));
    assert!(!valid(|family| family.basis = FamilyBasis::QueryHashOnly));
    let hash_only = || StatementId::HashOnly { hash: "F1".into(), schema: None };
    assert!(valid(|family| {
        (family.id, family.basis, family.text_digest) = (hash_only(), FamilyBasis::QueryHashOnly, None);
    }));

    assert!(!valid(|family| family.members.push(member(1))));
    assert!(!valid(|family| family.members.clear()));
    assert!(!valid(|family| family.members[0].query.query_id.clear()));
    assert!(valid(|family| family.members = (1..=16).map(member).collect()));
    assert!(!valid(|family| family.members = (1..=17).map(member).collect()));

    let hours = |count: usize| (0..count).map(|hour| period(&hour.to_string())).collect::<Vec<_>>();
    assert!(!valid(|family| family.members[0].periods.clear()));
    assert!(!valid(|family| family.members[0].periods.push(period("71"))));
    assert!(!valid(|family| family.members[0].periods.push(period(""))));
    assert!(valid(|family| family.members[0].periods = hours(24)), "a whole day");
    assert!(!valid(|family| family.members[0].periods = hours(25)));

    let rest = |members, periods| Some(OmittedMembers { members, periods });
    assert!(valid(|family| family.omitted = rest(1, hours(1))));
    assert!(!valid(|family| family.omitted = rest(0, hours(1))));
    assert!(!valid(|family| family.omitted = rest(1, vec![])));
}

#[test]
fn only_a_possible_amount_of_work_is_valid() {
    let with = |change: fn(&mut RecordedWork)| valid(|family| change(&mut family.members[0].periods[0].work));
    assert!(with(|work| work.calls = MAX_EXACT_COUNT as f64));
    assert!(!with(|work| work.calls = MAX_EXACT_COUNT as f64 + 2.0));
    assert!(!with(|work| work.calls = 0.5));
    assert!(!with(|work| work.calls = -1.0));
    assert!(with(|work| (work.elapsed_ms, work.cpu_ms) = (None, None)));
    assert!(!with(|work| work.elapsed_ms = Some(-1.0)));
    assert!(!with(|work| work.longest_ms = Some(f64::NAN)));
    assert!(!with(|work| work.cpu_ms = Some(f64::INFINITY)));
    assert!(!with(|work| work.longest_normal_ms = Some(-1.0)));
    assert!(with(|work| (work.longest_normal_ms, work.failed_calls) = (None, None)));
    assert!(with(|work| work.failed_calls = Some(work.calls)));
    assert!(!with(|work| work.failed_calls = Some(work.calls + 1.0)));
    assert!(!with(|work| work.failed_calls = Some(0.5)));
}

#[test]
fn work_adds_up_and_stays_unknown_or_a_lower_bound_when_one_part_is() {
    let locks = |ms| {
        let waits = RecordedWaits { known_ms: [(WaitClass::Lock, ms)].into(), unassigned_ms: 0.0 };
        RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() }
    };
    let part = |ms| RecordedWork {
        extent: WorkExtent::Exact,
        calls: 3.0,
        elapsed_ms: Some(ms),
        longest_ms: Some(ms),
        longest_normal_ms: Some(ms - 1.0),
        failed_calls: Some(1.0),
        cpu_ms: Some(1.0),
        totals: locks(ms),
        unread: Vec::new(),
    };
    let mut sum = RecordedWork::nothing();
    sum.add(&part(4.0));
    sum.add(&part(5.0));
    let ends = RecordedWork { longest_normal_ms: Some(4.0), failed_calls: Some(2.0), ..part(9.0) };
    assert_eq!(sum, RecordedWork { calls: 6.0, longest_ms: Some(5.0), cpu_ms: Some(2.0), ..ends });

    let nothing_known =
        |ms| RecordedWork { longest_ms: None, longest_normal_ms: None, failed_calls: None, cpu_ms: None, ..part(ms) };
    sum.add(&RecordedWork { extent: WorkExtent::AtLeast, ..nothing_known(1.0) });
    sum.add(&part(1.0));
    let unknown = nothing_known(11.0);
    let expected = RecordedWork { extent: WorkExtent::AtLeast, calls: 12.0, ..unknown };
    assert_eq!(sum, expected);
}

#[test]
fn of_two_amounts_the_larger_one_of_each_kind_is_kept() {
    let work = |calls, elapsed_ms, waits: &[(WaitClass, f64)]| RecordedWork {
        calls,
        elapsed_ms: Some(elapsed_ms),
        totals: RecordedTotals {
            waits: Some(RecordedWaits { known_ms: waits.iter().copied().collect(), unassigned_ms: 0.0 }),
            ..RecordedTotals::nothing()
        },
        ..RecordedWork::nothing()
    };
    let mut highest = work(7.0, 4.0, &[(WaitClass::Lock, 3.0)]);
    highest.raise_to(&work(2.0, 9.0, &[(WaitClass::Lock, 1.0), (WaitClass::Io, 5.0)]));
    assert_eq!(highest, work(7.0, 9.0, &[(WaitClass::Lock, 3.0), (WaitClass::Io, 5.0)]));
    highest.raise_to(&RecordedWork { elapsed_ms: None, ..work(8.0, 0.0, &[]) });
    assert_eq!((highest.calls, highest.elapsed_ms), (8.0, None), "the unknown one can be larger");
}

#[test]
fn work_with_rows_without_a_number_says_how_many_and_what_the_others_did() {
    let lock = WorkMeasure::Wait { class: WaitClass::Lock };
    let unread = |measure, rows, known| UnreadWork { measure, rows, known };
    let waits = |ms| RecordedWaits { known_ms: [(WaitClass::Lock, ms)].into(), unassigned_ms: 0.0 };
    let known = RecordedWork {
        calls: 1.0,
        elapsed_ms: Some(30.0),
        totals: RecordedTotals { waits: Some(waits(4.0)), ..RecordedTotals::nothing() },
        ..RecordedWork::nothing()
    };
    let partly = RecordedWork {
        elapsed_ms: None,
        unread: vec![unread(WorkMeasure::Elapsed, 1, 20.0), unread(lock, 2, 4.0)],
        ..known.clone()
    };
    for (one, other) in [(&known, &partly), (&partly, &known)] {
        let mut sum = one.clone();
        sum.add(other);
        assert_eq!(sum.unread, [unread(WorkMeasure::Elapsed, 1, 50.0), unread(lock, 2, 8.0)]);
        assert_eq!((sum.amount(WorkMeasure::Elapsed), sum.amount(lock)), (None, None));
        assert_eq!((sum.amount(WorkMeasure::Cpu), sum.is_valid()), (Some(0.0), true));
        let mut highest = one.clone();
        highest.raise_to(other);
        assert_eq!(highest.at_least(WorkMeasure::Elapsed), Some(unread(WorkMeasure::Elapsed, 1, 30.0)));
        assert_eq!(highest.amount(lock), None, "the one without a number can have waited longest");
    }
    let mut both = partly.clone();
    both.add(&partly);
    assert_eq!(both.unread, [unread(WorkMeasure::Elapsed, 2, 40.0), unread(lock, 4, 8.0)]);
    let nowhere = RecordedWork { elapsed_ms: None, totals: RecordedTotals::default(), ..known };
    both.add(&nowhere);
    assert_eq!((&both.unread[..], both.elapsed_ms, both.amount(lock)), (&[][..], None, None));
}

#[test]
fn a_list_of_missing_numbers_names_each_measure_once() {
    let valid = |unread| RecordedWork { elapsed_ms: None, cpu_ms: None, unread, ..RecordedWork::nothing() }.is_valid();
    let one = |measure| UnreadWork { measure, rows: 1, known: 0.0 };
    let (elapsed, cpu) = (one(WorkMeasure::Elapsed), one(WorkMeasure::Cpu));
    assert!(valid(vec![elapsed, cpu]));
    assert!(!valid(vec![cpu, elapsed]) && !valid(vec![cpu, cpu]));
    assert!(!valid(vec![UnreadWork { rows: 0, ..cpu }]));
    assert!(!valid(vec![UnreadWork { known: -1.0, ..cpu }]) && !valid(vec![UnreadWork { known: f64::NAN, ..cpu }]));
}

#[test]
fn the_work_of_a_family_includes_the_queries_that_are_not_listed() {
    let mut family = family();
    family.members[1].periods.push(period("72"));
    assert_eq!(family.work().calls, 6.0);
    family.omitted = Some(OmittedMembers { members: 3, periods: vec![period("71"), period("72")] });
    assert_eq!(family.work().calls, 10.0);
}

#[test]
fn an_id_fits_what_is_known_of_the_text() {
    let named = |id: StatementId, text: Option<&str>| {
        valid(|family| {
            family.id = id;
            family.text_digest = text.map(|text| digest(text.as_bytes()));
            family.basis = if text.is_some() { FamilyBasis::VerifiedDefinition } else { FamilyBasis::QueryHashOnly };
        })
    };
    let (one, other) = (Some("SELECT 1"), Some("SELECT 2"));
    let text_digest = digest(b"SELECT 1");
    let hash_only = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    assert!(named(hash_only("F1"), None) && !named(hash_only("F1"), one) && !named(hash_only(""), None));
    let both =
        |hash: &str| StatementId::HashAndText { hash: hash.into(), schema: None, text_digest: text_digest.clone() };
    assert!(named(both("F1"), one) && !named(both("F1"), other) && !named(both("F1"), None) && !named(both(""), one));
    let text = || StatementId::Text { schema: "sales".into(), text_digest: text_digest.clone() };
    assert!(named(text(), one) && !named(text(), other) && !named(text(), None));
}
