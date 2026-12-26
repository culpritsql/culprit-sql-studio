use super::{
    super::{first_hour_with_details, read_earlier, take, tests::*, thin},
    *,
};
use crate::tests::queries::plan as variant_of;
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    NativeQueryIdentity,
    ledger::{Covered, LastingQueryId, LedgerMeasure, UtcHour},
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

const NAMES: [&str; 3] = ["large", "limit", "small"];

fn lasting(name: &str) -> LastingQueryId {
    LastingQueryId(Digest::sha256(format!("{name} in every hour").as_bytes()))
}

fn ids() -> LastingQueryIds {
    NAMES.map(|name| (id(name), lasting(name))).into()
}

fn kept(covered: Covered, queries: &[QueryStat]) -> HourPage {
    kept_as(covered, queries, &ids())
}

/// The whole of the hour is a second long.
fn kept_as(covered: Covered, queries: &[QueryStat], ids: &LastingQueryIds) -> HourPage {
    let minute = covered.parts()[0].0 as u32 / 60;
    let mut page = page(minute, covered, &[(database_key(WorkMeasure::Elapsed), sum(1_000.0))]);
    page.measured.insert(LedgerMeasure::Work(WorkMeasure::Elapsed));
    keep_plans(&mut page, queries, ids);
    assert!(page.is_valid());
    page
}

fn names(page: &HourPage) -> Vec<&str> {
    NAMES.into_iter().filter(|name| page.plans.contains_key(&lasting(name))).collect()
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
    let large = &page.plans[&lasting("large")];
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
    keep_plans(&mut page, &[query("large", vec![ran("a", 5.0, 100.0, (1, 9))])], &ids());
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
        let mut plans = plans_of_day(&hour, &earlier, std::slice::from_ref(&now), &ids()).remove(&now.id).unwrap();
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
fn a_query_that_has_another_id_in_each_hour_is_still_the_same() {
    let now = query("large", vec![ran("slow", 10.0, 60.0, (30, 59))]);
    let before = query("small", vec![ran("fast", 20.0, 4.0, (1, 9))]);
    let same = [(now.id.clone(), lasting("large")), (before.id.clone(), lasting("large"))].into();
    let compared = |ids: &LastingQueryIds| {
        let hour = kept_as(Covered::whole(), std::slice::from_ref(&now), ids);
        let hours = vec![at(hour.hour.0 - 1, kept_as(Covered::whole(), std::slice::from_ref(&before), ids))];
        let earlier = EarlierPages { hours, ..EarlierPages::default() };
        plans_of_day(&hour, &earlier, std::slice::from_ref(&now), ids).remove(&now.id).map(|plans| plans.len())
    };
    assert_eq!((compared(&same), compared(&ids())), (Some(2), Some(1)));
    assert_eq!(compared(&LastingQueryIds::new()), None, "nobody knows what it's called in other hours");
}

#[test]
fn a_plan_of_the_day_has_the_numbers_of_the_server() {
    let now = query("large", vec![ran("slow", 10.0, 60.0, (30, 59))]);
    let mut hour = kept(Covered::whole(), std::slice::from_ref(&now));
    hour.plans.values_mut().flat_map(BTreeMap::values_mut).for_each(|plan| plan.native_id = "47".into());
    let day = plans_of_day(&hour, &EarlierPages::default(), std::slice::from_ref(&now), &ids());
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
        first.plans[&lasting("large")][id("a").as_str()].clone()
    };
    let plan = joined(Some(true), Some(2.0));
    assert_eq!((plan.runs, plan.elapsed_ms, plan.cpu_ms, plan.is_forced), (10.0, 1_000.0, Some(3.0), Some(true)));
    assert_eq!((plan.first.as_str(), plan.last.as_str()), ("2030-05-06T04:01:00Z", "2030-05-06T04:50:00Z"));
    assert_eq!(joined(Some(false), None).is_forced, Some(false));
    assert_eq!((joined(None, None).cpu_ms, joined(None, None).is_forced), (None, None));
}

#[test]
fn after_a_day_only_the_plans_that_another_one_replaced_stay() {
    let of = |hour, plans| at(hour, kept(Covered::whole(), &[query("large", plans)]));
    let fast = |minutes| ran("fast", 20.0, 4.0, minutes);
    let slow = || ran("slow", 10.0, 60.0, (30, 59));
    let stay = |plans, later: Vec<HourPage>| {
        let mut page = of(100, plans);
        keep_replaced_plans(&mut page, &later);
        assert!(page.is_valid());
        page.plans.values().map(BTreeMap::len).sum::<usize>()
    };
    let stays = |later| stay(vec![fast((1, 9))], later) == 1;
    assert!(stays(vec![of(101, vec![slow()])]));
    assert!(stays(vec![of(101, vec![fast((10, 29))]), of(102, vec![slow()])]), "it ran on, and then the other came");
    assert!(!stays(vec![of(101, vec![slow(), fast((10, 31))])]), "side by side");
    assert!(!stays(vec![of(101, vec![slow()]), of(102, vec![fast((58, 59))])]), "it came back");
    assert!(!stays(vec![of(101, vec![fast((10, 20))])]), "nothing replaced it");
    let slow_from = |first| vec![fast((1, 9)), ran("slow", 10.0, 60.0, (first, 20))];
    let beside = |first| stay(slow_from(first), vec![of(101, vec![slow()])]);
    assert_eq!((beside(9), beside(10)), (0, 1), "the hour itself had both");
    assert!(!stays(vec![]) && !stays(vec![at(101, kept(Covered::whole(), &[query("limit", vec![slow()])]))]));
    assert!(!stays(vec![of(99, vec![slow()])]), "an earlier hour");
    assert!(!stays(vec![HourPage { epoch: "second".into(), ..of(101, vec![slow()]) }]));
}

#[test]
fn a_slower_plan_is_compared_with_the_one_before_it_for_days() {
    let iso = |hour: i64, minute: i64| culprit_model::format::iso_from_epoch((hour * 3_600 + minute * 60) as f64);
    let ran_in = |hour: i64, name: &str, runs, mean_ms| PlanVariant {
        first_seen: Some(iso(hour, 1)),
        last_seen: Some(iso(hour, 59)),
        ..ran(name, runs, mean_ms, (1, 59))
    };
    let mut pages = Vec::<HourPage>::new();
    let change = 480_030;
    for hour in change - 30..change + 200 {
        let (name, mean_ms) = if hour < change { ("fast", 4.0) } else { ("slow", 60.0) };
        // No query runs in every hour, and this one had a weekend.
        if hour % 3 == 1 || (change + 50..change + 100).contains(&hour) {
            continue;
        }
        let now = query("large", vec![ran_in(hour, name, 5.0, mean_ms)]);
        let page = at(hour, kept(Covered::whole(), std::slice::from_ref(&now)));
        let earlier = read_earlier(&Saved(pages.clone(), vec![]), ["database-1"], page.hour).unwrap();
        let day = plans_of_day(&page, &earlier, std::slice::from_ref(&now), &ids()).remove(&now.id).unwrap();
        let fast = day.iter().find(|plan| plan.id == id("fast"));
        if hour >= change {
            let fast = fast.unwrap_or_else(|| panic!("nothing to compare with after {} hours", hour - change));
            assert_eq!(fast.executions, 85.0, "after {} hours", hour - change);
            assert_eq!(fast.last_seen.as_deref(), Some(iso(change - 1, 59).as_str()));
        }
        pages.push(page);
        let first = first_hour_with_details(UtcHour(hour));
        let hours = pages.clone();
        for page in pages.iter_mut().filter(|page| page.hour < first) {
            // The collector asks once for each hour.
            if page.input != Digest::sha256(b"asked") {
                keep_replaced_plans(page, &hours);
                page.input = Digest::sha256(b"asked");
            }
        }
    }
    let kept: usize = pages.iter().filter(|page| page.hour.0 < change).map(|page| page.plans.len()).sum();
    assert_eq!(kept, 17, "it ran in two of three hours, and its last 25 hours are left");
}

#[test]
fn the_plan_of_now_has_only_the_runs_of_the_day() {
    let now = query("large", vec![ran("slow", 10.0, 60.0, (30, 59))]);
    let hour = kept(Covered::whole(), std::slice::from_ref(&now));
    let of = |epoch: &str, plans| {
        let plans = kept(Covered::whole(), &[query("large", plans)]).plans;
        let HourPage { scope, source, .. } = hour.clone();
        let (amounts, read, large_so_far, statements, days) = Default::default();
        let older =
            OlderHours { scope, source, epoch: epoch.into(), amounts, read, large_so_far, statements, plans, days };
        let earlier = EarlierPages { older: vec![older], ..EarlierPages::default() };
        let plans = plans_of_day(&hour, &earlier, std::slice::from_ref(&now), &ids()).remove(&now.id).unwrap();
        plans.iter().map(|plan| plan.executions).sum::<f64>()
    };
    let before = |name, minutes| ran(name, 20.0, 4.0, minutes);
    assert_eq!(of("first", vec![before("fast", (1, 9))]), 30.0);
    assert_eq!(
        of("second", vec![before("fast", (1, 9))]),
        10.0,
        "a plan has another ID after the history started over"
    );
    assert_eq!(of("first", vec![before("slow", (1, 9))]), 10.0);
    // It ran, another one replaced it, and now it is back.
    let came_back = |last| of("first", vec![before("slow", (1, last)), before("fast", (10, 20))]);
    assert_eq!((came_back(9), came_back(10)), (30.0, 10.0), "or both ran beside each other");
}

#[test]
fn a_page_without_room_keeps_the_plans_of_its_largest_queries() {
    let queries: Vec<_> =
        (1..=20_u32).map(|nth| query(&nth.to_string(), vec![ran("a", 1.0, 10.0 * f64::from(nth), (1, 9))])).collect();
    let ids = (1..=20_u32).map(|nth| nth.to_string()).map(|name| (id(&name), lasting(&name))).collect();
    let mut page = kept_as(Covered::whole(), &queries, &ids);
    let entries = page.entries.clone();
    thin(&mut page, 8);
    let has = |nth: u32| page.plans.contains_key(&lasting(&nth.to_string()));
    assert_eq!((page.plans.len(), has(4), has(5)), (16, false, true));
    assert_eq!(page.entries, entries);
}
