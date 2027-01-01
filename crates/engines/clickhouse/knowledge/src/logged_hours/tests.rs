use super::*;
use culprit_model::{NativeQueryIdentity, NativeValue, plan::DefinitionPayload};

const SQL: &str = include_str!("../reads/sql/workload.sql");

fn at(time: &str) -> UtcInstant {
    UtcInstant::parse(&format!("2026-01-02T{time}Z")).unwrap()
}

fn log() -> StateSourceCoverage {
    StateSourceCoverage::collected(QueryFamilies::READ.source.name.into(), 1)
}

fn parts(report: &str, log: &StateSourceCoverage) -> Vec<String> {
    let parts = parts_of_read(&at(report), log);
    parts.iter().map(|part| format!("{}-{}", &part.from[11..16], &part.until[11..16])).collect()
}

#[test]
fn the_statement_counts_in_the_same_parts() {
    assert!(SQL.contains(&format!("(event_time_microseconds), {}) - ", PART.num_microseconds().unwrap())));
    for number in 0..MOST_PARTS {
        assert_eq!(SQL.matches(&format!("part = {number}")).count(), 4);
    }
    assert_eq!(SQL.matches("part = ").count(), 4 * MOST_PARTS);
}

#[test]
fn a_report_has_the_full_parts_of_its_time_that_the_log_has_for_certain() {
    assert_eq!(parts("03:04:00", &log()), ["02:50-02:55", "02:55-03:00"]);
    assert_eq!(parts("03:05:00", &log()), ["02:50-02:55", "02:55-03:00"], "it begins with one of them");
    assert_eq!(parts("03:05:30", &log()), ["02:55-03:00"], "the server may not have written the last one yet");
    assert_eq!(parts("03:06:00", &log()), ["02:55-03:00", "03:00-03:05"]);
    // A busy log is only read for the last five minutes or the last one.
    let shorter = |time: &str| {
        let time = format!("2026-01-02T{time}.000000Z");
        StateSourceCoverage { unread_log: Some(Box::new(UnreadLog::Before { time })), ..log() }
    };
    assert_eq!(parts("03:04:00", &shorter("02:59:00")), [""; 0]);
    assert_eq!(parts("03:06:00", &shorter("03:00:00")), ["03:00-03:05"]);
    let refused = StateSourceCoverage::unavailable(
        QueryFamilies::READ.source.name.into(),
        culprit_model::ErrorCode::PermissionDenied,
        None,
    );
    assert_eq!(parts("03:04:00", &refused), [""; 0]);
}

/// The next report starts five minutes after the last one is through.
#[test]
fn the_reports_of_a_day_have_every_part() {
    let first = at("00:00:00").datetime();
    let reports = (0..).map(|report| first + TimeDelta::milliseconds(report * 307_500));
    let mut read: Vec<_> = reports
        .take_while(|report| *report < first + TimeDelta::days(1))
        .flat_map(|report| full_parts(&Window::ending(report, HISTORY_MINUTES).unwrap()))
        .collect();
    let all = read.len();
    read.dedup();
    read.sort_unstable();
    read.dedup();
    assert!(read.windows(2).all(|two| two[1] == two[0] + 1), "none is missing");
    assert!(all > read.len(), "and most of them are in two reports");
}

fn family(id: &str, parts: [[u64; 4]; 2], all: [[u64; 5]; 2]) -> ClickHouseQueryFamily {
    let work = |[executions, elapsed_ms, cpu_us, without_profile]: [u64; 4]| ClickHouseLoggedWork {
        executions,
        elapsed_ms,
        cpu_us,
        without_profile,
    };
    let all = all.map(|[runs, elapsed, cpu, without, families]| ClickHousePopulationPart {
        families,
        work: work([runs, elapsed, cpu, without]),
    });
    let crate::evidence::ClickHouseObservation::QueryFamily(mut family) =
        crate::test_capture::family(id, "SELECT count() FROM events")
    else {
        panic!("a family")
    };
    (family.parts, family.population.parts) = (parts.map(work).into(), all.into());
    family
}

fn statement(id: &str) -> StatementRow {
    let identity = NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() };
    StatementRow { id: id.into(), identity, sql: DefinitionPayload::for_native_display("SELECT 1".into()), row: 0 }
}

#[test]
fn what_the_list_leaves_out_is_the_rest_of_each_part() {
    let all = [[9, 900, 90_000, 0, 4], [5, 500, 50_000, 1, 2]];
    let busy = family("1", [[6, 700, 60_000, 0], [2, 300, 30_000, 0]], all);
    let quiet = family("2", [[1, 100, 10_000, 0], [0, 0, 0, 0]], all);
    let statements = || vec![statement("1"), statement("2")];
    let report = at("03:04:00");
    let work = logged_work(&report, &log(), &[&busy, &quiet], statements()).unwrap();
    let [first, second] = &work.parts[..] else { panic!("two parts") };
    let numbers = |work: &RecordedWork| (work.calls, work.elapsed_ms, work.cpu_ms);
    assert_eq!(
        first.listed.iter().map(numbers).collect::<Vec<_>>(),
        [(6.0, Some(700.0), Some(60.0)), (1.0, Some(100.0), Some(10.0))]
    );
    assert_eq!((first.others, numbers(&first.work_of_others)), (2, (2.0, Some(100.0), Some(20.0))));
    // One of the others has no profile. So nobody knows how much processor time they needed.
    assert_eq!((second.others, numbers(&second.work_of_others)), (1, (3.0, Some(200.0), None)));
    let known = second.work_of_others.at_least(WorkMeasure::Cpu).unwrap();
    assert_eq!((known.rows, known.known), (1, 20.0));
    assert!(work.parts.iter().flat_map(|part| &part.listed).all(|work| work.failed_calls.is_none() && work.is_valid()));

    let quiet_time = logged_work(&report, &log(), &[], vec![]).unwrap();
    assert!(quiet_time.parts.len() == 2 && quiet_time.parts.iter().all(|part| part.work_of_others.calls == 0.0));
    let too_much = family("2", [[4, 100, 10_000, 0], [0, 0, 0, 0]], all);
    assert!(logged_work(&report, &log(), &[&busy, &too_much], statements()).is_none(), "more than all together");
    let older = ClickHouseQueryFamily { parts: vec![], ..busy };
    assert!(logged_work(&report, &log(), &[&older], vec![statement("1")]).is_none(), "nobody asked for them yet");
}

#[test]
fn a_query_is_the_same_one_in_each_report_and_another_one_in_another_database() {
    let context: BTreeMap<String, NativeValue> = BTreeMap::new();
    let name = |id: &str, database: &str| NativeQueryIdentity {
        query_id: id.into(),
        qualifiers: [("database".into(), database.into()), ("node".into(), "node".into())].into(),
    };
    let key = |query: &NativeQueryIdentity, text: &str| {
        let query =
            RecordedQuery { query, context: &context, text: Some(text), plans: vec![], work: RecordedWork::nothing() };
        let identity = QueryHashes.identify(&query).unwrap();
        assert_eq!((identity.text_key, identity.text), (TextKey::IsTheHash, Some(text)));
        format!("{:?}", identity.hash)
    };
    let orders = name("42", "orders");
    assert_eq!(key(&orders, "SELECT 1"), key(&orders, "SELECT 2"), "only a value is another one");
    assert_ne!(key(&orders, "SELECT 1"), key(&name("42", "stock"), "SELECT 1"));
    assert_ne!(key(&orders, "SELECT 1"), key(&name("43", "orders"), "SELECT 1"));
}

#[test]
fn only_a_report_of_one_database_has_hours() {
    let of = |partition| (HOURS.history)(&partition).ok();
    let history = of(SourcePartition::Target).unwrap();
    assert_eq!(history.population, CollectedQueryPopulation::Unpartitioned);
    assert_eq!(of(SourcePartition::InstanceLocal { member: None, epoch: None }), None);
}
