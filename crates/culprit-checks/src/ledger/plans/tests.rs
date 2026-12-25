use super::{
    super::{take, tests::*, thin},
    *,
};
use crate::tests::queries::plan as variant_of;
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    NativeQueryIdentity,
    ledger::{Covered, LedgerMeasure},
};

fn id(name: &str) -> String {
    Digest::sha256(name.as_bytes()).into_string()
}

/// A plan that ran between these minutes of the hour of the page.
fn ran(name: &str, runs: f64, mean_ms: f64, (first, last): (u32, u32)) -> PlanVariant {
    let at = |minute| Some(format!("2030-05-06T04:{minute:02}:00.0005Z"));
    PlanVariant {
        id: id(name),
        first_seen: at(first),
        last_seen: at(last),
        is_forced: Some(false),
        cpu_time_ms: Some(runs),
        logical_reads: None,
        ..variant_of(name, runs, mean_ms)
    }
}

fn query(name: &str, plans: Vec<PlanVariant>) -> QueryStat {
    let scan = ScanFixture::healthy()
        .query(&id(name), "SELECT total FROM app.orders", |query| {
            query.plans = plans;
            query.native_identity = Some(NativeQueryIdentity { query_id: "3".into(), qualifiers: BTreeMap::new() });
        })
        .admit();
    scan.base().fields().workload.as_ref().unwrap().queries.iter().find(|query| query.id == id(name)).unwrap().clone()
}

/// The whole of the hour is a second long.
fn kept(covered: Covered, queries: &[QueryStat]) -> HourPage {
    let minute = covered.parts()[0].0 as u32 / 60;
    let mut page = page(minute, covered, &[(whole_key(WorkMeasure::Elapsed), sum(1_000.0))]);
    page.measured.insert(LedgerMeasure::Work(WorkMeasure::Elapsed));
    keep_plans(&mut page, queries);
    assert!(page.is_valid());
    page
}

fn names(page: &HourPage) -> Vec<&str> {
    let names = ["large", "limit", "small"].into_iter();
    names.filter(|name| page.plans.contains_key(id(name).as_str())).collect()
}

#[test]
fn a_page_keeps_all_plans_of_the_queries_that_took_enough_of_the_hour() {
    let small_too = vec![ran("a", 5.0, 100.0, (1, 9)), ran("b", 1.0, 0.1, (3, 3))];
    let queries = [
        query("large", small_too),
        query("limit", vec![ran("c", 1.0, 1.0, (3, 3))]),
        query("small", vec![ran("d", 1.0, 0.9, (3, 3))]),
    ];
    let page = kept(Covered::whole(), &queries);
    assert_eq!(names(&page), ["large", "limit"]);
    let large = &page.plans[id("large").as_str()];
    assert_eq!(large.len(), 2);
    let first = &large[id("a").as_str()];
    assert_eq!((first.native_id.as_str(), first.runs, first.elapsed_ms), (id("a").as_str(), 5.0, 500.0));
    assert_eq!(first.first.as_str(), "2030-05-06T04:01:00Z", "to the millisecond");
}

#[test]
fn a_query_with_a_plan_that_cannot_be_described_has_none() {
    let unknown = PlanVariant { last_seen: None, ..ran("b", 1.0, 1.0, (3, 3)) };
    let of = |plans| names(&kept(Covered::whole(), &[query("large", plans)])).len();
    assert_eq!(of(vec![ran("a", 5.0, 100.0, (1, 9)), unknown]), 0);
    assert_eq!(of(vec![variant_of("8", 5.0, 100.0)]), 0, "an ID of a live scan changes when Query Store is cleared");
    assert_eq!(of(vec![]), 0);
    // Nobody knows how much of the hour it was.
    let mut page = page(1, Covered::whole(), &[]);
    keep_plans(&mut page, &[query("large", vec![ran("a", 5.0, 100.0, (1, 9))])]);
    assert!(page.plans.is_empty());
}

#[test]
fn the_day_has_the_runs_of_each_plan_in_all_of_its_hours() {
    let now = query("large", vec![ran("slow", 10.0, 60.0, (30, 59))]);
    let hour = kept(Covered::whole(), std::slice::from_ref(&now));
    let fast = |hours, runs| {
        let page = kept(Covered::whole(), &[query("large", vec![ran("fast", runs, 4.0, (1, 9))])]);
        at(hour.hour.0 - hours, page)
    };
    let of = |hours: Vec<HourPage>| {
        let earlier = EarlierPages { hours, ..EarlierPages::default() };
        let mut plans = plans_of_day(&hour, &earlier, std::slice::from_ref(&now)).remove(&now.id).unwrap();
        plans.sort_by(|one, other| one.total_time_ms.total_cmp(&other.total_time_ms));
        plans.into_iter().map(|plan| (plan.executions, plan.mean_time_ms, plan.cpu_time_ms)).collect::<Vec<_>>()
    };
    let slow = (10.0, 60.0, Some(10.0));
    assert_eq!(of(vec![]), [slow]);
    assert_eq!(of(vec![fast(1, 20.0), fast(24, 30.0)]), [(50.0, 4.0, Some(50.0)), slow]);
    assert_eq!(of(vec![fast(25, 20.0), fast(-1, 20.0)]), [slow], "outside the day");
    let other = |change: fn(&mut HourPage)| {
        let mut page = fast(1, 20.0);
        change(&mut page);
        of(vec![page])
    };
    assert_eq!(other(|page| page.scope = "database-2".into()), [slow]);
    assert_eq!(other(|page| page.epoch = "second".into()), [slow]);
    assert_eq!(other(|page| page.source = "other".into()), [slow]);
    assert_eq!(of(vec![hour.clone()]), [slow], "the hour itself counts once");
}

#[test]
fn a_plan_of_the_day_has_the_numbers_of_the_server() {
    let now = query("large", vec![ran("slow", 10.0, 60.0, (30, 59))]);
    let mut hour = kept(Covered::whole(), std::slice::from_ref(&now));
    hour.plans.values_mut().flat_map(BTreeMap::values_mut).for_each(|plan| plan.native_id = "47".into());
    let day = plans_of_day(&hour, &EarlierPages::default(), std::slice::from_ref(&now));
    let [plan] = day[&now.id].as_slice() else { panic!("{day:?}") };
    assert_eq!((plan.native_id(), plan.id.as_str(), now.native_id()), ("47", id("slow").as_str(), "3"));
    assert_eq!((plan.first_seen.as_deref(), plan.is_forced), (Some("2030-05-06T04:30:00Z"), Some(false)));
}

#[test]
fn parts_of_an_hour_say_nothing_that_one_of_them_does_not_know() {
    let of = |covered, forced, cpu_time_ms, minutes| {
        let plan = PlanVariant { is_forced: forced, cpu_time_ms, ..ran("a", 5.0, 100.0, minutes) };
        kept(covered, &[query("large", vec![plan])])
    };
    let joined = |forced, cpu| {
        let mut first = of(part(0, 1_800), Some(false), Some(1.0), (1, 20));
        take(&mut first, of(part(1_800, 3_600), forced, cpu, (31, 50)));
        first.plans[id("large").as_str()][id("a").as_str()].clone()
    };
    let plan = joined(Some(true), Some(2.0));
    assert_eq!((plan.runs, plan.elapsed_ms, plan.cpu_ms, plan.is_forced), (10.0, 1_000.0, Some(3.0), Some(true)));
    assert_eq!((plan.first.as_str(), plan.last.as_str()), ("2030-05-06T04:01:00Z", "2030-05-06T04:50:00Z"));
    assert_eq!(joined(Some(false), None).is_forced, Some(false));
    assert_eq!((joined(None, None).cpu_ms, joined(None, None).is_forced), (None, None));
}

#[test]
fn plans_are_kept_as_long_as_an_hour_is_compared_with_them_and_go_before_any_number() {
    let newest = UtcHour(100);
    assert_eq!(first_hour_with_plans(newest), newest.earlier(24));
    let mut page = kept(Covered::whole(), &[query("large", vec![ran("a", 5.0, 100.0, (1, 9))])]);
    let entries = page.entries.clone();
    thin(&mut page, 8);
    assert_eq!((page.plans.len(), page.entries), (0, entries));
}
