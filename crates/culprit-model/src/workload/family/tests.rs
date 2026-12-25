use super::*;
use crate::{WaitClass, plan::digest, workload::RecordedWaits};

fn period(native_id: &str) -> RecordedPeriod {
    RecordedPeriod {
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
        plans: vec![],
        periods: vec![period("71")],
    }
}

fn family() -> StatementFamily {
    StatementFamily {
        id: StatementId::Hash { hash: "F1".into(), schema: None },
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
    assert!(valid(|family| (family.basis, family.text_digest) = (FamilyBasis::QueryHashOnly, None)));

    assert!(!valid(|family| family.members.push(member(1))));
    assert!(!valid(|family| family.members.clear()));
    assert!(!valid(|family| family.members[0].query.query_id.clear()));
    assert!(valid(|family| family.members = (1..=MAX_FAMILY_MEMBERS).map(member).collect()));
    assert!(!valid(|family| family.members = (0..=MAX_FAMILY_MEMBERS).map(member).collect()));

    let hours = |count: usize| (0..count).map(|hour| period(&hour.to_string())).collect::<Vec<_>>();
    assert!(!valid(|family| family.members[0].periods.clear()));
    assert!(!valid(|family| family.members[0].periods.push(period("71"))));
    assert!(!valid(|family| family.members[0].periods.push(period(""))));
    assert!(valid(|family| family.members[0].periods = hours(MAX_FAMILY_PERIODS)));
    assert!(!valid(|family| family.members[0].periods = hours(MAX_FAMILY_PERIODS + 1)));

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
        cpu_ms: Some(1.0),
        totals: locks(ms),
    };
    let mut sum = RecordedWork::nothing();
    sum.add(&part(4.0));
    sum.add(&part(5.0));
    assert_eq!(sum, RecordedWork { calls: 6.0, longest_ms: Some(5.0), cpu_ms: Some(2.0), ..part(9.0) });

    sum.add(&RecordedWork { extent: WorkExtent::AtLeast, longest_ms: None, cpu_ms: None, ..part(1.0) });
    sum.add(&part(1.0));
    let unknown = RecordedWork { longest_ms: None, cpu_ms: None, ..part(11.0) };
    let expected = RecordedWork { extent: WorkExtent::AtLeast, calls: 12.0, ..unknown };
    assert_eq!(sum, expected);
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
    let hash = |hash: &str| StatementId::Hash { hash: hash.into(), schema: None };
    assert!(named(hash("F1"), one) && named(hash("F1"), None) && !named(hash(""), one));
    let unknown = |hash: &str| StatementId::TextUnknown { hash: hash.into(), schema: None };
    assert!(named(unknown("F1"), None) && !named(unknown("F1"), one) && !named(unknown(""), None));
    let second =
        |hash: &str| StatementId::HashAndText { hash: hash.into(), schema: None, text_digest: text_digest.clone() };
    assert!(named(second("F1"), one) && !named(second("F1"), other) && !named(second(""), one));
    let text = || StatementId::Text { schema: "sales".into(), text_digest: text_digest.clone() };
    assert!(named(text(), one) && !named(text(), other) && !named(text(), None));
}
