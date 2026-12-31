use super::*;
use crate::collector::outbox::repository::Journal;
use culprit_checks::ledger::{DailyLedger, Ledger};
use culprit_model::{
    Digest, NativeQueryIdentity, SharedResourceIdentity, StateSourceCoverage, TelemetryInterval, UtcInstant,
    cause::CauseSubject,
    coverage::OtherMembers,
    ledger::{Covered, LastingQueryId, LedgerKey, LedgerMeasure, LedgerValue, NotRead, PlanInHour, Reading},
    workload::{
        family::{
            FamilyBasis, FamilyMember, FollowedAs, RecordedPeriod, RecordedWork, StatementFamily, StatementId,
            WorkExtent,
        },
        share::RankedStatements,
    },
};
use culprit_protocol::OutboxLimits;

fn journal(root: &std::path::Path) -> Journal {
    let limits = OutboxLimits { max_bytes: 1 << 30, max_captures: 2 };
    Journal::create(&root.join("journal.sqlite3"), &"a".repeat(32), limits).unwrap()
}

fn failures(name: &str) -> LedgerKey {
    LedgerKey { subject: CauseSubject::Application { name: name.into() }, by: None, measure: LedgerMeasure::Failures }
}

fn sum(amount: f64) -> LedgerValue {
    LedgerValue::Sum { amount, extent: WorkExtent::Exact }
}

/// Some seconds of an hour in which each application failed this often.
fn part(hour: i64, covered: Covered, failed: &[(&str, f64)]) -> HourPage {
    HourPage {
        scope: "database-1".into(),
        source: "made-up".into(),
        hour: UtcHour(hour),
        epoch: "first".into(),
        text_rules: None,
        read_at: UtcInstant::parse("2030-05-06T05:01:00Z").unwrap(),
        input: Digest::sha256(format!("{hour} {covered:?} {failed:?}").as_bytes()),
        covered,
        skipped: false,
        measured: [LedgerMeasure::Failures].into(),
        entries: failed.iter().map(|&(name, amount)| (failures(name), sum(amount))).collect(),
        left_out: BTreeMap::new(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }
}

fn whole(hour: i64, amount: f64) -> HourPage {
    part(hour, Covered::whole(), &[("shop", amount)])
}

fn write(journal: &mut Journal, parts: Vec<HourPage>) {
    journal.with_tx(|tx| save(tx, parts, &OutboxLimits::default())).unwrap();
}

fn hours(journal: &Journal, name: &str, before: i64, hours: u16) -> Vec<Reading> {
    journal
        .with_conn(|conn| {
            let window = HoursBefore { before: UtcHour(before), hours };
            let ledger = Ledger::open(&SavedPages(conn), "database-1", window)?;
            Ok(ledger.hours(&failures(name)).map(|(_, reading)| reading).collect())
        })
        .unwrap()
}

fn days(journal: &Journal, before: i64, days: u16) -> Vec<Reading> {
    journal
        .with_conn(|conn| {
            let window = DaysBefore { before: UtcDay(before), days };
            let ledger = DailyLedger::open(&SavedPages(conn), "database-1", window)?;
            Ok(ledger.days(&failures("shop")).map(|(_, reading, _)| reading).collect())
        })
        .unwrap()
}

const NO_PAGE: Reading = Reading::NotRead(NotRead::NoPage);

#[test]
fn parts_of_an_hour_add_up_and_a_repeated_delivery_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let first = part(50, Covered::part(0, 1_800).unwrap(), &[("shop", 5.0)]);
    let second = part(50, Covered::part(1_800, 3_600).unwrap(), &[("shop", 2.0)]);
    write(&mut journal, vec![first.clone()]);
    assert_eq!(hours(&journal, "shop", 51, 1), [Reading::at_least(sum(5.0))]);
    write(&mut journal, vec![second.clone(), first.clone()]);
    write(&mut journal, vec![first, second]);
    assert_eq!(hours(&journal, "shop", 51, 2), [NO_PAGE, Reading::known(sum(7.0))]);
}

#[test]
fn a_day_keeps_its_numbers_when_its_hours_go_and_a_late_hour_does_not_replace_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    write(&mut journal, (0..48).map(|hour| whole(hour, 1.0)).collect());
    // The twelfth day with the first one: the hours of the first day go.
    write(&mut journal, vec![whole(11 * 24, 9.0)]);
    assert_eq!(hours(&journal, "shop", 48, 48)[..24], [NO_PAGE; 24]);
    assert_eq!(hours(&journal, "shop", 48, 24), [Reading::known(sum(1.0)); 24]);
    let expected = [Reading::known(sum(24.0)); 2];
    assert_eq!(days(&journal, 2, 2), expected);
    write(&mut journal, vec![whole(3, 50.0)]);
    assert_eq!(days(&journal, 2, 2), expected);
    // The day that is 35 days old goes too.
    write(&mut journal, vec![whole(34 * 24, 9.0)]);
    assert_eq!(days(&journal, 2, 2), expected);
    write(&mut journal, vec![whole(35 * 24, 9.0)]);
    assert_eq!(days(&journal, 2, 2), [NO_PAGE, Reading::known(sum(24.0))]);
}

#[test]
fn after_a_day_an_hour_keeps_only_the_plans_that_another_one_replaced() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let ran = |hour: i64, plan: &str| {
        let ended = UtcInstant::from_millis(hour * 3_600_000).unwrap();
        let ran = PlanInHour {
            native_id: "7".into(),
            runs: 20.0,
            elapsed_ms: 5.0,
            cpu_ms: None,
            logical_reads: None,
            first: ended.clone(),
            last: ended,
            is_forced: Some(false),
        };
        let query = LastingQueryId(Digest::sha256(b"query"));
        let plans = [(query, [(Digest::sha256(plan.as_bytes()), ran)].into())].into();
        HourPage { plans, ..whole(hour, 1.0) }
    };
    let with_plans = |journal: &Journal| {
        let all = UtcHour(0)..UtcHour(999);
        let pages = journal.with_conn(|conn| saved::hours(conn, "database-1", all)).unwrap();
        pages.into_iter().filter(|page| !page.plans.is_empty()).map(|page| page.hour.0).collect::<Vec<_>>()
    };
    write(&mut journal, vec![ran(50, "fast"), ran(51, "fast"), ran(52, "slow")]);
    write(&mut journal, vec![whole(74, 1.0)]);
    assert_eq!(with_plans(&journal), [50, 51, 52], "a later hour is compared with all of them");
    write(&mut journal, vec![ran(78, "slow")]);
    assert_eq!(with_plans(&journal), [50, 51, 78]);
    // An hour that comes so late brings only its numbers.
    write(&mut journal, vec![ran(53, "late")]);
    assert_eq!(with_plans(&journal), [50, 51, 78]);
    // The query stops for days. The plan that it had last wasn't replaced.
    write(&mut journal, vec![whole(150, 1.0)]);
    assert_eq!(with_plans(&journal), [50, 51]);
    // They go with their hours.
    write(&mut journal, vec![whole(14 * 24, 1.0)]);
    assert_eq!(with_plans(&journal), [0_i64; 0]);
}

#[test]
fn small_numbers_of_old_hours_go_first_and_the_reader_says_so() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let names: Vec<_> = (0..40).map(|number| format!("application-{number:02}")).collect();
    let busy = |hour| {
        let failed: Vec<_> = names.iter().zip(1..).map(|(name, amount)| (name.as_str(), f64::from(amount))).collect();
        part(hour, Covered::whole(), &failed)
    };
    write(&mut journal, (0..48).map(busy).collect());
    let used = |journal: &Journal| journal.with_conn(|conn| saved::scope_bytes(conn, "database-1")).unwrap();
    let room = used(&journal) * 9 / 10;
    journal.with_tx(|tx| make_room(tx, "database-1", room)).unwrap();
    assert!(used(&journal) <= room);
    let (largest, smallest) = (names.last().unwrap(), &names[0]);
    assert_eq!(hours(&journal, largest, 48, 48), [Reading::known(sum(40.0)); 48]);
    let small = hours(&journal, smallest, 48, 48);
    assert!(small[0].proven() == Some(0.0) && small[0].possible() > Some(1.0), "{:?}", small[0]);
    assert_eq!(small[47], Reading::known(sum(1.0)));

    // Next to no room: the newest hour stays, and all older ones are missing instead of zero.
    journal.with_tx(|tx| make_room(tx, "database-1", 1)).unwrap();
    let left = hours(&journal, largest, 48, 48);
    assert_eq!((left[..47].to_vec(), left[47]), (vec![NO_PAGE; 47], Reading::known(sum(40.0))));
}

#[test]
fn an_interval_is_compared_with_every_history_of_its_own_database() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let source = crate::collector::outbox::tests::source();
    let interval = &source.query_history().unwrap().interval;
    let own = UtcHour::containing(&UtcInstant::parse(&interval.from).unwrap());
    let database = source.target.telemetry_id().unwrap();
    let page = |scope: String, hours: i64| HourPage { scope, ..whole(own.earlier(hours).0, 1.0) };
    let scopes = [database.clone(), format!("{database}/secondary"), format!("{database}2")];
    write(&mut journal, scopes.iter().flat_map(|scope| [0, 24, 25].map(|hours| page(scope.clone(), hours))).collect());
    let pages = journal.with_conn(|conn| to_compare(conn, &source, &[])).unwrap();
    let found: BTreeSet<_> = pages.hours.into_iter().map(|page| (page.scope, own.0 - page.hour.0)).collect();
    let expected = scopes[..2].iter().flat_map(|scope| [0, 24].map(|hours| (scope.clone(), hours)));
    assert_eq!(found, expected.collect());
    // Of the hours before that day, it only gets how much each of them had.
    let older: Vec<_> = pages.older.iter().map(|older| &older.scope).collect();
    assert_eq!(older, scopes[..2].iter().collect::<Vec<_>>());
    let amounts = pages.older.iter().flat_map(|older| older.amounts.values().flatten());
    assert!(amounts.clone().count() > 0 && amounts.into_iter().all(|(hour, _)| *hour == own.earlier(25)));
}

/// One read of the interval that `source` describes: a statement that needed half of it.
fn read_of(
    source: &CollectionDescription,
    id: StatementId,
    interval: &TelemetryInterval,
) -> (RankedStatements, HourPage) {
    let of = |elapsed_ms| RecordedWork { calls: 10.0, elapsed_ms: Some(elapsed_ms), ..RecordedWork::nothing() };
    let mut ranked = RankedStatements::without_work(interval.clone());
    ranked.whole[0].work.add(&of(2_000_000.0));
    let has_text = matches!(id, StatementId::HashAndText { .. });
    ranked.statements.push(StatementFamily {
        basis: if has_text { FamilyBasis::VerifiedDefinition } else { FamilyBasis::QueryHashOnly },
        text_digest: has_text.then(|| "text".into()),
        id,
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![FamilyMember {
            query: NativeQueryIdentity { query_id: "42".into(), qualifiers: BTreeMap::new() },
            object: None,
            object_lookup: None,
            plans: vec![],
            periods: vec![RecordedPeriod::one(interval.clone(), of(1_000_000.0))],
        }],
        omitted: None,
    });
    let read = rules::ReadInterval {
        scope: source.target.telemetry_id().unwrap(),
        source: "history".into(),
        query_ids: culprit_protocol::QueryIdGeneration::InTarget,
        recording: culprit_protocol::IntervalRecording::Throughout,
        read_at: UtcInstant::parse(&interval.until).unwrap(),
        input: Digest::sha256(interval.native_id.as_bytes()),
    };
    let page = rules::page_of(read, &ranked, None).unwrap().unwrap();
    (ranked, page)
}

#[test]
fn a_statement_is_still_the_same_one_after_a_restart() {
    let by_hash = StatementId::HashOnly { hash: "0A".into(), schema: None };
    let with_text = StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: "text".into() };
    for [before, after] in [[&by_hash, &with_text], [&with_text, &by_hash]] {
        let root = tempfile::tempdir().unwrap();
        let mut first = journal(root.path());
        let source = crate::collector::outbox::tests::source();
        let interval = source.query_history().unwrap().interval.clone();
        let hour_before = |at: &str| {
            let at = UtcInstant::parse(at).unwrap().datetime() - chrono::Duration::hours(1);
            at.to_rfc3339()
        };
        let earlier = TelemetryInterval {
            native_id: "7".into(),
            from: hour_before(&interval.from),
            until: hour_before(&interval.until),
        };
        let (mut ranked, mut page) = read_of(&source, before.clone(), &earlier);
        rules::compare(&mut ranked, &mut page, &EarlierPages::default()).unwrap();
        write(&mut first, vec![page]);
        drop(first);

        let reopened = Journal::open(&root.path().join("journal.sqlite3"), &"a".repeat(32), true).unwrap();
        let saved = reopened.with_conn(|conn| to_compare(conn, &source, &[])).unwrap();
        let (mut ranked, mut page) = read_of(&source, after.clone(), &interval);
        rules::compare(&mut ranked, &mut page, &saved).unwrap();
        assert_eq!(ranked.followed_as(after), FollowedAs::Statement { id: before.clone() });
        // Without what was saved, it would be another one.
        rules::compare(&mut ranked, &mut page, &EarlierPages::default()).unwrap();
        assert_eq!(ranked.followed_as(after), FollowedAs::Statement { id: after.clone() });
    }
}

/// The resource history of ten minutes that end twenty minutes after this hour.
fn resource_history(hour: i64) -> CollectionDescription {
    let at = |minute: i64| culprit_model::format::iso_from_epoch((hour * 3_600 + minute * 60) as f64);
    let database = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "shop",
        "sql.example.invalid",
        1433,
        None,
    );
    CollectionDescription {
        target: database.into(),
        source: "resources".into(),
        partition: culprit_protocol::SourcePartition::Target,
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: culprit_core::telemetry::SourceObservation::retained_samples(
            culprit_protocol::SampleHistoryDescription {
                from: at(10),
                until: at(20),
                observed_at: at(21),
                available_from: Some(at(0)),
                available_until: Some(at(20)),
                expected_samples: 0,
                nominal_period_ms: Some(15_000),
            },
        ),
    }
}

#[test]
fn a_resource_history_goes_on_from_its_own_hour_and_the_one_before_it() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let source = resource_history(500);
    let scope = source.target.telemetry_id().unwrap();
    let of_the_database = |hour| HourPage { scope: scope.clone(), ..whole(hour, 1.0) };
    write(&mut journal, vec![of_the_database(498), of_the_database(499), of_the_database(500), whole(500, 1.0)]);
    let mut found = journal.with_conn(|conn| to_compare(conn, &source, &[])).unwrap();
    found.hours.sort_by_key(|page| page.hour);
    assert_eq!(found, EarlierPages { hours: vec![of_the_database(499), of_the_database(500)], ..Default::default() });
}

/// The saved state of a database, read ten minutes after this hour.
fn saved_state(hour: i64) -> CollectionDescription {
    let at = culprit_model::format::iso_from_epoch((hour * 3_600 + 600) as f64);
    CollectionDescription {
        observation: culprit_core::telemetry::SourceObservation::plain_snapshot(
            culprit_protocol::StateSnapshotDescription {
                dataset: culprit_core::telemetry::SnapshotDataset::Operational,
                observed_from: at.clone(),
                observed_until: at,
                records: 0,
                sources: Vec::new(),
            },
        ),
        ..resource_history(hour)
    }
}

#[test]
fn a_saved_state_gets_every_hour_and_day_of_its_own_source() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let source = saved_state(24 * 500);
    let scope = source.target.telemetry_id().unwrap();
    let own = source.partition.logical_source_id(&source.target, &source.source).unwrap();
    let of = |name: &str, hour| HourPage { scope: scope.clone(), source: name.into(), ..whole(hour, 1.0) };
    let found = |journal: &Journal| journal.with_conn(|conn| to_compare(conn, &source, &[])).unwrap();

    write(&mut journal, vec![of("another", 470 * 24)]);
    assert_eq!(found(&journal), EarlierPages::default(), "its own source read no limit yet");
    // Both go on together, because the newest hour of either closes the old ones of both.
    for day in 470..500 {
        write(&mut journal, vec![of("another", day * 24), of(&own, day * 24)]);
    }
    let EarlierPages { hours, days, older } = found(&journal);
    assert!(older.is_empty());
    assert!(hours.iter().map(|page| &page.source).chain(days.iter().map(|page| &page.source)).all(|read| *read == own));
    let mut read: Vec<_> =
        hours.iter().map(|page| page.hour.in_day().0).chain(days.iter().map(|page| page.day)).collect();
    read.sort();
    assert_eq!(read, (470..500).map(UtcDay).collect::<Vec<_>>());
    assert_eq!(days.len(), 30 - usize::from(rules::DAYS_WITH_HOURS));
}

/// Another server can take over the writes of a database. What filled up under the one before it goes on filling up.
#[test]
fn the_copy_that_takes_the_writes_gets_the_pages_of_the_server_before_it() {
    let read_on = |server: &str, writable| {
        let mut source = saved_state(24 * 500);
        let member = SharedResourceIdentity {
            engine: source.target.engine(),
            kind: culprit_model::SharedResourceKind::Instance,
            namespace: culprit_model::NativeIdentity::new("fixture-network"),
            native: culprit_model::NativeIdentity::new(server),
        };
        source.partition =
            culprit_protocol::SourcePartition::InstanceLocal { member: Some(member), epoch: Some("its start".into()) };
        let snapshot = source.observation.snapshot().unwrap().clone();
        source.observation = SourceObservation::local_resource(snapshot, writable);
        source
    };
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let first = read_on("db-host-1", true);
    let page = HourPage {
        scope: first.target.telemetry_id().unwrap(),
        source: series_of(&first).unwrap(),
        ..whole(499 * 24, 1.0)
    };
    write(&mut journal, vec![page.clone()]);
    let found = |source| journal.with_conn(|conn| to_compare(conn, &source, &[])).unwrap().hours;
    assert_eq!(found(read_on("db-host-2", true)), [page]);
    assert_eq!(found(read_on("db-host-2", false)), [], "a readable copy has numbers of its own");
}

/// Each member of a cluster has a page of its own, also one that has left the cluster.
#[test]
fn a_member_of_a_cluster_gets_what_the_others_counted_too() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let mut source = saved_state(24 * 500);
    let scope = source.target.telemetry_id().unwrap();
    let counted = |source: &str, measure| HourPage {
        scope: scope.clone(),
        source: source.into(),
        measured: [measure].into(),
        entries: BTreeMap::new(),
        ..whole(499 * 24, 1.0)
    };
    let (another, unrelated) = (counted("another", LedgerMeasure::IndexReads), counted("x", LedgerMeasure::Failures));
    write(&mut journal, vec![another.clone(), unrelated]);
    let found = |source: &CollectionDescription| journal.with_conn(|conn| to_compare(conn, source, &[])).unwrap().hours;
    assert_eq!(found(&source), [], "one server counts everything");

    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a saved state") };
    let others = OtherMembers { listed: vec![], all_listed: true };
    snapshot.sources = vec![StateSourceCoverage::collected("pg_index".into(), 0).with_other_members(Some(others))];
    assert_eq!(found(&source), [another]);
}

/// A poll of the database ten minutes after this hour, on a server that is known or not.
fn poll(hour: i64, member: Option<SharedResourceIdentity>) -> CollectionDescription {
    let at = culprit_model::format::iso_from_epoch((hour * 3_600 + 600) as f64);
    CollectionDescription {
        partition: culprit_protocol::SourcePartition::InstanceLocal { member, epoch: None },
        observation: culprit_core::telemetry::SourceObservation::plain_activity(
            culprit_protocol::ActivitySnapshotDescription {
                epoch: None,
                database_writable: None,
                observed_from: at.clone(),
                at: at.clone(),
                observed_until: at,
                scope: culprit_model::MeasurementScope::Database,
                population: culprit_protocol::ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
                native_rows: 0,
                counted: Default::default(),
                observations: 0,
                coverage: culprit_model::StateSourceCoverage::collected("sessions".into(), 0),
            },
        ),
        ..resource_history(hour)
    }
}

#[test]
fn a_poll_gets_the_last_day_of_the_waits_that_its_database_and_its_server_had() {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: culprit_model::SharedResourceKind::Instance,
        namespace: culprit_model::NativeIdentity::new("fixture-network"),
        native: culprit_model::NativeIdentity::new("db-host-1"),
    };
    let server = member.telemetry_id().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let source = poll(500, Some(member));
    let database = source.target.telemetry_id().unwrap();
    let own = source.partition.logical_source_id(&source.target, &source.source).unwrap();
    let waits = |scope: &str, source: &str, hour| HourPage {
        scope: scope.into(),
        source: source.into(),
        measured: [LedgerMeasure::WaitingAtOnce].into(),
        entries: BTreeMap::new(),
        ..whole(hour, 1.0)
    };
    let found = |journal: &Journal, source: &CollectionDescription| {
        let mut hours = journal.with_conn(|conn| to_compare(conn, source, &[])).unwrap().hours;
        hours.sort_by(|one, other| (&one.scope, one.hour).cmp(&(&other.scope, other.hour)));
        hours
    };
    let of_another_kind = HourPage { scope: database.clone(), ..whole(499, 1.0) };
    write(&mut journal, vec![of_another_kind, waits(&server, "poll of stock", 498)]);
    assert_eq!(found(&journal, &source), [waits(&server, "poll of stock", 498)]);
    assert_eq!(found(&journal, &poll(500, None)), [], "nobody knows its server");

    write(&mut journal, [476, 477, 500].map(|hour| waits(&database, &own, hour)).into());
    let mut expected = [477, 500].map(|hour| waits(&database, &own, hour)).to_vec();
    expected.push(waits(&server, "poll of stock", 498));
    expected.sort_by(|one, other| (&one.scope, one.hour).cmp(&(&other.scope, other.hour)));
    assert_eq!(found(&journal, &source), expected);
}

/// A read of the deadlocks of an hour, and one deadlock ten minutes after it began.
fn deadlock(hour: i64) -> (CollectionDescription, ExportedRecord) {
    let at = |seconds: i64| culprit_model::format::iso_from_epoch((hour * 3_600 + seconds) as f64);
    let history = culprit_protocol::EventHistoryDescription {
        from: at(0),
        until: at(1_200),
        observed_at: at(1_260),
        retained_from: None,
        history_complete: false,
        read_until: None,
        next: None,
        unavailable_error: None,
    };
    let source = CollectionDescription {
        partition: culprit_protocol::SourcePartition::Target,
        source: "system_health".into(),
        observation: SourceObservation::event_history(history),
        ..resource_history(hour)
    };
    let process = |id: &str| culprit_model::deadlock::DeadlockProcess { id: id.into(), ..Default::default() };
    let event = culprit_protocol::DeadlockEvent {
        position: Digest::sha256(b"a position").into_string(),
        file_id: Digest::sha256(b"a file").into_string(),
        file_offset: "1".into(),
        graph_ordinal: 0,
        at: at(600),
        processes: vec![process("p1"), process("p2")],
        resources: vec![],
        pattern: culprit_model::deadlock::DeadlockPattern::Cycle,
    };
    let capture = culprit_model::CaptureIdentity { observation_id: "a read".into(), revision: None };
    let row = ExportedRecord::new(&source, &capture, TelemetryRecord::Deadlock(event)).unwrap();
    (source, row)
}

#[test]
fn a_deadlock_gets_the_day_before_it_from_every_source_of_its_database() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path());
    let (source, row) = deadlock(500);
    let database = source.target.telemetry_id().unwrap();
    let deadlocks = |source: &str, hour: i64| {
        let subject = CauseSubject::Deadlock {
            group: culprit_model::plan::deadlock::DeadlockGroup {
                pattern: culprit_model::deadlock::DeadlockPattern::Cycle,
                objects: vec!["app.orders".into()],
            },
        };
        let at = UtcInstant::parse(&culprit_model::format::iso_from_epoch((hour * 3_600 + 60) as f64)).unwrap();
        let event = culprit_model::ledger::SeenEvent { at, incident: None };
        let key = LedgerKey { subject: subject.clone(), by: None, measure: LedgerMeasure::WaitingAtOnce };
        HourPage {
            scope: database.clone(),
            source: source.into(),
            measured: [LedgerMeasure::WaitingAtOnce].into(),
            entries: [(key, LedgerValue::Highest { value: 2.0 })].into(),
            events: [(subject, [(Digest::sha256(b"one"), event)].into())].into(),
            ..whole(hour, 1.0)
        }
    };
    let another = HourPage { scope: format!("{database}2"), ..deadlocks("collector", 499) };
    let of_another_kind = HourPage { scope: database.clone(), ..whole(498, 1.0) };
    write(&mut journal, vec![another, of_another_kind, deadlocks("collector", 475), deadlocks("collector", 476)]);
    write(&mut journal, vec![deadlocks("server", 499), deadlocks("collector", 500)]);
    let found = |rows: &[ExportedRecord]| {
        let mut hours = journal.with_conn(|conn| to_compare(conn, &source, rows)).unwrap().hours;
        hours.sort_by_key(|page| page.hour);
        hours
    };
    // The day before it began in the middle of an hour, so that hour belongs to it.
    let expected = [deadlocks("collector", 476), deadlocks("server", 499), deadlocks("collector", 500)];
    assert_eq!(found(std::slice::from_ref(&row)), expected);
    assert_eq!(found(&[]), [], "a read without a deadlock needs none");
}
