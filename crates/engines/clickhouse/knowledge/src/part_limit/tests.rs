use super::*;
use crate::evidence::{ClickHouseExecution, ClickHouseRequestIdentity};
use culprit_check_kit::{
    Finding,
    outlook::{EarlierLevel, EarlierLevels},
    test_support::{FixtureScan, ScanFixture, assert_reports, findings},
};
use culprit_model::{ledger::UtcHour, outlook::Outlook};

fn partition(table: &str, active_parts: u64) -> ClickHousePartLimit {
    ClickHousePartLimit {
        node: "n1".into(),
        database: "shop".into(),
        observed_us: 1,
        table: table.into(),
        partition_id: "all".into(),
        active_parts,
        bytes_on_disk: active_parts * 1_000,
        slows_from: 1_000,
        refuses_from: 3_000,
        largest_average_bytes: 1 << 30,
    }
}

fn judged_in(fixture: &FixtureScan, partitions: &[ClickHousePartLimit]) -> Vec<Finding> {
    let points: Vec<_> = partitions.iter().cloned().map(ClickHouseObservation::PartLimit).collect();
    findings(fixture, &bind(fixture.origin(), points.iter(), std::iter::empty()))
}

fn judged(partitions: &[ClickHousePartLimit]) -> Vec<Finding> {
    judged_in(&ScanFixture::of(&culprit_clickhouse_portable::PROFILE).admit(), partitions)
}

/// What the log kept about a statement whose slowest run named these tables.
fn runs(tables: &[&str], written_rows: u64) -> ClickHouseQueryResources {
    let focus = ClickHouseRequestIdentity {
        node: "n1".into(),
        database: "shop".into(),
        query_id: "one".into(),
        started_us: 1,
        ended_us: 2,
    };
    let run = ClickHouseExecution {
        tables: tables.iter().map(ToString::to_string).collect(),
        endpoint: None,
        focus,
        family: "1".into(),
        client: None,
        statement: None,
        outcome: "QueryFinish".into(),
        exception_code: 0,
        query_duration_ms: 1,
        read_rows: 0,
        read_bytes: 0,
        written_rows,
        written_bytes: 0,
        memory_usage: 0,
        profile: Default::default(),
    };
    ClickHouseQueryResources { examples: vec![run], ..Default::default() }
}

#[test]
fn an_observation_needs_its_time_active_parts_and_refusal_threshold() {
    let measured = partition("orders", 1_000);
    let valid = |row| ClickHouseObservation::PartLimit(row).is_valid();
    assert!(valid(measured.clone()));
    assert!(!valid(ClickHousePartLimit { observed_us: 0, ..measured.clone() }));
    assert!(!valid(ClickHousePartLimit { active_parts: 0, ..measured.clone() }));
    assert!(!valid(ClickHousePartLimit { refuses_from: 0, ..measured }));
}

#[test]
fn only_the_twenty_tables_nearest_their_limit_are_reported() {
    let partitions: Vec<_> = (0..21).map(|id| partition(&format!("t{id}"), 1_000 + id * 50)).collect();
    let reports = judged(&partitions);
    assert_eq!(reports.len(), 20);
    assert_eq!(reports[0].id.as_str(), "part-limit:n1:t20");
    assert_eq!(reports[19].id.as_str(), "part-limit:n1:t1");
}

#[test]
fn a_table_whose_merges_keep_up_is_never_reported() {
    assert!(judged(&[partition("orders", 50), partition("events", 999)]).is_empty());
}

#[test]
fn a_table_is_reported_once_its_inserts_wait_and_is_high_once_they_fail() {
    assert_reports("part-limit:n1:orders", Severity::Medium, judged(&[partition("orders", 1_000)]));
    let [waits] = judged(&[partition("orders", 2_999)]).try_into().unwrap();
    assert_eq!(
        (waits.severity, &*waits.title),
        (Severity::Medium, "Inserts into orders wait because it has too many parts")
    );
    let [fails] = judged(&[partition("orders", 3_000)]).try_into().unwrap();
    assert_eq!(
        (fails.severity, &*fails.title),
        (Severity::High, "The table orders refuses inserts because it has too many parts")
    );
}

#[test]
fn a_table_that_never_lets_an_insert_wait_is_reported_shortly_before_it_refuses_them() {
    let at_once = |active_parts| ClickHousePartLimit { slows_from: 0, ..partition("orders", active_parts) };
    assert!(judged(&[at_once(2_399)]).is_empty());
    let [tight] = judged(&[at_once(2_400)]).try_into().unwrap();
    assert_eq!(
        (tight.severity, &*tight.title),
        (Severity::Medium, "The table orders soon refuses inserts because it has too many parts")
    );
    assert!(!tight.summary.contains("waits"), "{}", tight.summary);
}

#[test]
fn a_table_is_judged_by_its_own_limits_and_by_its_fullest_partition() {
    let own = ClickHousePartLimit { slows_from: 100, refuses_from: 200, ..partition("small", 150) };
    let january = ClickHousePartLimit { partition_id: "202601".into(), ..partition("orders", 1_200) };
    let [small, orders] = judged(&[partition("orders", 60), january, own]).try_into().unwrap();
    assert_eq!([&*small.id, &*orders.id], ["part-limit:n1:small", "part-limit:n1:orders"], "the nearest comes first");
    assert!(orders.summary.contains("1,200 active parts"), "{}", orders.summary);
}

/// ClickHouse takes no notice of the number if the parts of the fullest partition are large already.
#[test]
fn a_partition_of_large_parts_may_have_any_number_of_them() {
    let of_size = |bytes: u64| ClickHousePartLimit { bytes_on_disk: 3_100 * bytes, ..partition("orders", 3_100) };
    assert!(judged(&[of_size((1 << 30) + 1), partition("orders", 1_100)]).is_empty());
    assert_eq!(judged(&[of_size(1 << 30)]).len(), 1);
    assert_eq!(judged(&[ClickHousePartLimit { largest_average_bytes: 0, ..of_size(2 << 30) }]).len(), 1);
}

#[test]
fn a_table_that_gets_there_within_a_week_is_reported_before() {
    let table = ClickHousePartLimit { slows_from: 0, refuses_from: 1_200, ..partition("orders", 900) };
    let after_two_weeks = |per_day: f64| {
        let fixture = ScanFixture::of(&culprit_clickhouse_portable::PROFILE).admit();
        let now = UtcHour::containing(&fixture.base().fields().taken_at);
        let level = |day: i64| {
            let used = 900.0 - per_day * day as f64;
            EarlierLevel { at: now.earlier(day * 24), last: used, highest: used }
        };
        let levels = [(limit_of(&table).limit, (1..=14).map(level).collect())];
        let fixture = fixture.with_earlier_levels(EarlierLevels::new(now, levels.into()));
        judged_in(&fixture, std::slice::from_ref(&table))
    };
    assert!(after_two_weeks(0.0).is_empty());
    assert!(after_two_weeks(10.0).is_empty(), "that takes a month");
    let [soon] = after_two_weeks(50.0).try_into().unwrap();
    assert!(matches!(soon.facts.outlook, Some(Outlook::ReachesLimit { .. })), "{:?}", soon.facts.outlook);
    assert_eq!(soon.title, "The table orders refuses inserts in about 6 days");
}

#[test]
fn the_statements_that_write_to_the_table_most_often_are_named() {
    let fixture = ScanFixture::of(&culprit_clickhouse_portable::PROFILE).admit();
    let of = |tables: &[&str]| runs(tables, 10);
    let logged = [
        ("rare", 5.0, of(&["shop.orders"])),
        ("often", 900.0, of(&["shop.`orders`"])),
        ("generated", 7.0, of(&["_table_function.numbers", "shop.orders"])),
        ("another-table", 10_000.0, of(&["shop.events"])),
        ("either-of-two", 10_000.0, of(&["shop.events", "shop.orders"])),
        ("reads-only", 10_000.0, runs(&["shop.orders"], 0)),
        ("fourth", 1.0, of(&["shop.orders"])),
    ];
    let statements =
        logged.iter().map(|(id, executions, resources)| LoggedStatement { id, executions: *executions, resources });
    let point = ClickHouseObservation::PartLimit(partition("orders", 1_500));
    let [found] = findings(&fixture, &bind(fixture.origin(), [&point].into_iter(), statements)).try_into().unwrap();
    assert_eq!(found.queries.iter().map(|query| &*query.id).collect::<Vec<_>>(), ["often", "generated", "rare"]);
    assert!(found.summary.contains("The listed statements write to this table most often."), "{}", found.summary);

    let [nobody] = judged(&[partition("orders", 1_500)]).try_into().unwrap();
    assert!(nobody.queries.is_empty());
    assert!(nobody.summary.contains("merges can't keep up"), "{}", nobody.summary);
}
