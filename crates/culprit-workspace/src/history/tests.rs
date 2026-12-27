use culprit_checks::history::ages;
use culprit_core::analysis::history::{date_new_indexes, index_event, set_aside_replica_usage};
use culprit_model::changes::epoch;

fn is_usage_reset(event: &ChangeEvent) -> bool {
    index_event(event).is_usage_reset()
}

fn index_table(index: &culprit_core::IndexStat) -> EventTable {
    EventTable::new(&index.schema, &index.table)
}

fn latest_creation(index: &culprit_core::IndexStat, events: &[ChangeEvent], first: Option<f64>) -> Option<String> {
    let events = events.iter().map(index_event).collect::<Vec<_>>();
    ages::latest_creation((&index.schema, &index.table), &index.name, &events, first)
}

use super::*;
use culprit_core::analysis::history_diff::diff_in;
use culprit_core::{Report, SnapshotDraft as Snapshot};
use culprit_model::{
    Capability, CountedFrom, CounterStart,
    events::{EventAction, EventKind, EventSource, EventTable},
    key,
};
#[cfg(test)]
use culprit_portable_roster::engine_ids;

mod jobs;

fn demo() -> Snapshot {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/pg-demo.report.json");
    let report: Report = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    report.snapshot
}

/// The demo for a test that moves it to other days. It says when its counters started, and no index is older than those.
fn demo_of_another_day() -> Snapshot {
    let mut demo = demo();
    demo.indexes.iter_mut().for_each(|index| index.base.counters_since = None);
    demo
}

#[test]
fn warm_jobless_history_keeps_the_timeline_and_index_ages_without_full_decodes() {
    use chrono::{DateTime, Duration};
    use reports::HISTORY_FULL_DECODES;

    let dir = tempfile::tempdir().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let first = DateTime::parse_from_rfc3339("2026-10-10T08:00:00Z").unwrap();
    let mut snapshot = demo();
    let mut index = snapshot.indexes.remove(snapshot.indexes.iter().position(|index| !index.is_primary_key).unwrap());
    index.counters_since = None;
    let mut previous = None;
    let mut expected = Vec::new();
    let mut references = Vec::new();
    let mut added_at = String::new();
    for offset in 0..MAX_BACKFILL + 5 {
        let at = first + Duration::minutes(5 * offset as i64);
        snapshot.id = at.format("%Y%m%dT%H%M%S.000Z").to_string();
        snapshot.taken_at = at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        if offset == MAX_BACKFILL + 1 {
            added_at.clone_from(&snapshot.taken_at);
            snapshot.indexes.push(index.clone());
        }
        let changes = culprit_core::analysis::history_diff::diff_in(
            previous.as_ref(),
            &snapshot,
            Vec::new(),
            culprit_model::engine_access::EngineAccess::admitted(crate::fixture_admission::fixture_engine(
                &snapshot.server.engine,
            )),
        );
        expected.extend(changes.iter().cloned());
        references.extend(event_inputs(&snapshot, previous.as_ref()));
        reports::save(dir.path(), &crate::fixture_admission::analyze_fixture(snapshot.clone())).unwrap();
        keep_scan(dir.path(), &snapshot, previous.as_ref(), &changes);
        previous = Some(snapshot.clone());
    }
    let end = epoch(&snapshot.taken_at).unwrap();
    let start = epoch("2026-10-10T08:00:00Z").unwrap();
    HISTORY_FULL_DECODES.with(|count| count.set(0));
    let EventHistory { events: actual, inputs, unread_until } =
        events_traced(dir.path(), start, end, Some(&snapshot), &roster).unwrap();
    assert_eq!(actual, in_range(expected, start, end));
    assert_eq!(inputs, references);
    assert_eq!(unread_until, None);
    let ages = date_new_indexes(&reports::SavedHistory::new(dir.path(), &roster), &mut snapshot, &[], engine).unwrap();
    assert_eq!(snapshot.indexes.last().unwrap().created_at_latest.as_deref(), Some(added_at.as_str()));
    assert!(ages.iter().any(|baseline| baseline.scan.taken_at == added_at));
    assert_eq!(HISTORY_FULL_DECODES.with(std::cell::Cell::get), 0);

    for id in reports::report_ids(dir.path()).unwrap() {
        std::fs::remove_file(path(dir.path(), &id).unwrap()).unwrap();
    }
    let Candidates { history, missing } = read_candidates(dir.path(), start, end, None, &roster).unwrap();
    assert_eq!(HISTORY_FULL_DECODES.with(std::cell::Cell::get), MAX_BACKFILL);
    // The five oldest scans are the ones left out, so the newest change is still told.
    let kept: Vec<_> =
        reports::report_ids(dir.path()).unwrap().iter().map(|id| path(dir.path(), id).unwrap().exists()).collect();
    assert_eq!(kept.iter().position(|kept| *kept), Some(5));
    assert!(kept[5..].iter().all(|kept| *kept));
    assert!(history.events.iter().any(|event| event.at == added_at));
    assert_eq!(missing.unopened, 5);
    assert_eq!(missing.unopened_until.as_deref(), Some("2026-10-10T08:20:00Z"));
    assert_eq!(history.unread_until, missing.unopened_until);
    assert_eq!(
        missing.notes().map(|note| note.to_string()).collect::<Vec<_>>(),
        ["Changes from Sat Oct 10 08:20 UTC or earlier can be missing here, because 5 saved scans weren't opened. A \
          timeline opens at most 30 saved scans, the newest first."]
    );
}

#[test]
fn the_newest_scans_of_the_period_come_first_and_the_ones_after_it_last() {
    let ids: Vec<_> = (8..12).map(|hour| format!("20261010T{hour:02}0000.000Z")).collect();
    let order = |end: &str| {
        let (period, order) = newest_first(&ids, epoch(end).unwrap());
        (period, order.collect::<Vec<_>>())
    };
    assert_eq!(order("2026-10-10T09:00:00Z"), (2, vec![1, 0, 2, 3]));
    assert_eq!(order("2026-10-10T09:00:01Z"), (3, vec![2, 1, 0, 3]));
    assert_eq!(order("2026-10-10T12:00:00Z"), (4, vec![3, 2, 1, 0]));
}

/// The middle report is damaged: its own changes are gone, and the scan after it has nothing to compare itself with.
#[test]
fn one_damaged_report_keeps_the_changes_of_the_healthy_scans() {
    let dir = tempfile::tempdir().unwrap();
    let roster = crate::fixture_admission::fixture_roster();
    let engine = crate::fixture_admission::fixture_engine(&engine_ids::POSTGRES);
    let access = culprit_model::engine_access::EngineAccess::admitted(engine);
    let scan = |hour: u32| {
        let mut scan = demo();
        scan.id = format!("20261010T{hour:02}0000.000Z");
        scan.taken_at = format!("2026-10-10T{hour:02}:00:00Z");
        scan
    };
    let (first, mut second, damaged, last) = (scan(8), scan(9), scan(10), scan(11));
    second.indexes.pop();
    for scan in [&first, &second, &damaged, &last] {
        reports::save(dir.path(), &crate::fixture_admission::analyze_fixture(scan.clone())).unwrap();
        let _ = std::fs::remove_file(path(dir.path(), &scan.id).unwrap());
    }
    let file = reports::report_path(dir.path(), &damaged.id).unwrap();
    std::fs::write(&file, "{").unwrap();
    let read = |start: &str| {
        read_candidates(dir.path(), epoch(start).unwrap(), epoch(&last.taken_at).unwrap(), None, roster).unwrap()
    };

    let Candidates { history, missing } = read("2026-10-10T08:30:00Z");
    let dropped = diff_in(Some(&first), &second, Vec::new(), access);
    assert!(!dropped.is_empty() && dropped.iter().all(|event| history.events.contains(event)));
    let files = |missing: &Missing| missing.unreadable.iter().map(|(file, _)| file.clone()).collect::<Vec<_>>();
    assert_eq!(files(&missing), std::slice::from_ref(&file), "it is named once, though the next scan needed it too");
    assert_eq!(missing.unopened, 0);
    let said = format!(
        "The changes that 1 saved scan noticed are missing here, because its report can't be read: {}.",
        file.display()
    );
    assert_eq!(missing.notes().map(|note| note.to_string()).collect::<Vec<_>>(), [said]);
    // What the last scan could tell alone isn't kept as all that it noticed.
    assert!(read_record(dir.path(), &second.id).is_some());
    assert!(read_record(dir.path(), &last.id).is_none());

    // The damaged report is before the period, and the first scan of the period needs it.
    assert_eq!(files(&read("2026-10-10T10:30:00Z").missing), std::slice::from_ref(&file));
    // An index age needs every scan of its period.
    let window = (epoch(&first.taken_at).unwrap(), epoch(&last.taken_at).unwrap());
    assert!(events(dir.path(), window.0, window.1, roster).is_err());

    reports::save(dir.path(), &crate::fixture_admission::analyze_fixture(damaged)).unwrap();
    let repaired = read("2026-10-10T08:30:00Z");
    assert!(repaired.missing.unreadable.is_empty() && repaired.missing.notes().next().is_none());
    assert!(read_record(dir.path(), &last.id).is_some());
}

#[test]
fn stored_scan_inputs_include_the_earlier_observation_within_the_same_millisecond() {
    let dir = tempfile::tempdir().unwrap();
    let mut previous = demo();
    previous.id = "20261010T080000.000Z".into();
    previous.taken_at = "2026-10-10T10:00:00+02:00".into();
    let mut current = previous.clone();
    current.id = "20261010T080000.001Z".into();
    current.taken_at = "2026-10-10T08:00:00.000000001Z".into();
    previous.indexes.pop();
    let engine = crate::fixture_admission::fixture_engine(&current.server.engine);
    let observed = ChangeEvent::new(
        EventKind::Code,
        EventSource::Database,
        "native-procedure",
        &current.taken_at,
        "native change",
    )
    .object("native-procedure");
    let events = diff_in(
        Some(&previous),
        &current,
        vec![observed.clone()],
        culprit_model::engine_access::EngineAccess::admitted(engine),
    );
    assert!(events.iter().any(|e| e.after.as_deref() == Some(previous.taken_at.as_str())));
    keep_scan(dir.path(), &current, Some(&previous), &events);
    let saved = read(dir.path(), &current.id).unwrap();
    let current_input = culprit_model::identity::ScanReference::from(&current);
    let previous_input = culprit_model::identity::ScanReference::from(&previous);
    assert_eq!(saved.inputs, [current_input.clone(), previous_input]);

    assert!(saved.events.contains(&observed));

    previous.taken_at = "2026-10-10T10:00:00.000000001+02:00".into();
    assert_eq!(event_inputs(&current, Some(&previous)), [current_input]);
}

#[test]
fn saved_events_render_for_the_reader_without_changing_their_evidence() {
    let dir = std::env::temp_dir().join(format!("culprit-history-language-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let current = demo();
    let mut previous = current.clone();
    previous.taken_at = "2026-10-01T00:00:00Z".into();
    previous.indexes.pop();
    let id = current.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    let mut events = culprit_model::i18n::scope("fr", || diff_in(Some(&previous), &current, Vec::new(), access));
    assert!(!events.is_empty());
    let raw = ChangeEvent::new(
        EventKind::Code,
        EventSource::Database,
        "native-object",
        &current.taken_at,
        "engine.history.restarted",
    )
    .detail("native <raw> event detail")
    .object("native-object");
    events.push(raw.clone());
    keep_scan(&dir, &current, Some(&previous), &events);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path(&dir, &current.id).unwrap()).unwrap()).unwrap();
    assert!(
        stored["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["title"].get("source").is_some())
            .all(|e| e["title"]["text"] == "")
    );
    assert_eq!(stored["events"].as_array().unwrap().last().unwrap()["title"]["text"], raw.title.text());
    let en = culprit_model::i18n::scope("en", || read(&dir, &current.id).unwrap().events);
    let fr = culprit_model::i18n::scope("fr", || read(&dir, &current.id).unwrap().events);
    assert_eq!(en.len(), fr.len());
    assert_eq!(en.last(), Some(&raw));
    assert_eq!(fr.last(), Some(&raw));
    assert!(en.iter().zip(&fr).any(|(en, fr)| en.title != fr.title));
    for (mut en, mut fr) in en.into_iter().zip(fr) {
        en.clear_rendered_text();
        fr.clear_rendered_text();
        assert_eq!(en, fr);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_scan_dates_the_index_it_saw_appear() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-history-new-index-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut after = demo_of_another_day();
    after.id = "20261011T080000.000Z".into();
    after.taken_at = "2026-10-11T08:00:00Z".into();
    let mut before = after.clone();
    before.id = "20261010T080000.000Z".into();
    before.taken_at = "2026-10-10T08:00:00Z".into();
    let added = before.indexes.remove(before.indexes.iter().position(|i| !i.is_primary_key).unwrap()).base.name;
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(before.clone(), &[], &roster, owner).unwrap())
        .unwrap();

    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let changes = diff_in(Some(&before), &after, Vec::new(), access);
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut after, &changes, owner).unwrap();
    for i in &after.indexes {
        let expected = (i.name == added).then_some("2026-10-11T08:00:00Z");
        assert_eq!(i.created_at_latest.as_deref(), expected, "{}", i.name);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn mariadb_userstat_demo() -> Snapshot {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.server.product = "MariaDB 10.11".into();
    snapshot.server.capabilities.retain(|capability| *capability != Capability::PerformanceSchema);
    if !snapshot.server.has(Capability::IndexUsage) {
        snapshot.server.capabilities.push(Capability::IndexUsage);
    }
    assert!(!snapshot.indexes.is_empty());
    snapshot
}

#[test]
fn index_age_and_counter_wording_agree_on_the_observed_mariadb_source() {
    use culprit_check_kit::{settings::CounterClock, test_support::counted_for};

    let dir = tempfile::tempdir().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let history = reports::SavedHistory::new(dir.path(), &roster);
    for (product, performance_schema, index_usage, observed_only) in [
        ("MariaDB 10.11", false, true, true),
        ("MariaDB 10.11", true, true, false),
        ("MariaDB 10.11", false, false, false),
        ("MySQL 8.4.11", false, true, false),
    ] {
        let mut snapshot = mariadb_userstat_demo();
        snapshot.server.product = product.into();
        if performance_schema {
            snapshot.server.capabilities.push(Capability::PerformanceSchema);
        }
        if !index_usage {
            snapshot.server.capabilities.retain(|capability| *capability != Capability::IndexUsage);
        }
        for index in &mut snapshot.indexes {
            index.counters_since = None;
        }
        date_new_indexes(&history, &mut snapshot, &[], owner).unwrap();
        let since = observed_only.then_some(snapshot.taken_at.as_str());
        assert!(snapshot.indexes.iter().all(|index| index.counters_since.as_deref() == since), "{product}");

        let taken_at = snapshot.taken_at.as_str();
        let from = counted_for(240.0, taken_at, CounterStart::ServerStart);
        let profile = owner.spec();
        let clock = CounterClock::observed::<(), (), (), ()>(&snapshot.server, None, from.as_ref(), taken_at, profile);
        assert_eq!(matches!(clock, CounterClock::Owner(_)), observed_only, "{product}");
        assert_eq!(clock.period().days, (!observed_only).then_some(10.0), "{product}");
    }
}

#[test]
fn cluster_counter_wording_only_overrides_a_missing_duration() {
    use culprit_check_kit::{settings::CounterClock, test_support::counted_for};

    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
    let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    let taken_at = snapshot.taken_at.as_str();
    let clock = |from: Option<&CountedFrom>| {
        CounterClock::observed::<(), (), (), ()>(&snapshot.server, None, from, taken_at, owner.spec())
    };
    assert!(matches!(clock(None), CounterClock::Owner(_)));
    let from = counted_for(48.0, taken_at, CounterStart::StatisticsReset);
    let known = clock(from.as_ref());
    assert!(matches!(known, CounterClock::Known(_)));
    let period = known.period();
    assert_eq!(period.start, key!("support.since.reset"));
    // The start is a whole second, and the scan's own time isn't.
    assert!((0.0..1.0).contains(&((period.days.unwrap() - 2.0) * 86_400.0)), "{period:?}");
}

// The false flag: someone follows Culprit's own advice (SET GLOBAL userstat = ON) and scans again; the server has
// been up for months, so every index userstat hasn't seen read was "unused" at once. Its counters count from the
// first scan that saw them, here this one: no index is old enough to call unused yet.
#[test]
fn userstat_counters_count_from_the_scans_that_saw_them() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-history-userstat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut relabelled = demo();
    relabelled.server.engine = engine_ids::MYSQL;
    relabelled.identity.as_mut().unwrap().engine = engine_ids::MYSQL;
    relabelled.server.product = "MariaDB 10.11".into();
    relabelled.server.capabilities.retain(|capability| *capability != Capability::PerformanceSchema);
    relabelled.server.capabilities.push(Capability::IndexUsage);
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&relabelled, &roster).err(),
        Some(culprit_model::EngineRefusal::UnknownEngine { tag: "postgres".into() }),
    );
    let mut s = mariadb_userstat_demo();
    s.taken_at = "2026-10-11T08:00:00Z".into();
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut s, &[], owner).unwrap();
    assert!(s.indexes.iter().all(|i| i.created_at_latest.as_deref() == Some("2026-10-11T08:00:00Z")));
    // A week of scans that all counted with userstat: since the first of them.
    let mut first = s.clone();
    first.id = "20261003T080000.000Z".into();
    first.taken_at = "2026-10-03T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(first, &[], &roster, owner).unwrap()).unwrap();
    // The next scan's own collect, dated afresh.
    s.indexes.iter_mut().for_each(|i| (i.counters_since, i.created_at_latest) = (None, None));
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut s, &[], owner).unwrap();
    assert!(s.indexes.iter().all(|i| i.created_at_latest.as_deref() == Some("2026-10-03T08:00:00Z")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn observed_index_age_stops_at_an_unreadable_scan_even_with_a_warm_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let scan = |day: u8| {
        let mut snapshot = mariadb_userstat_demo();
        snapshot.id = format!("202610{day:02}T080000.000Z");
        snapshot.taken_at = format!("2026-10-{day:02}T08:00:00Z");
        for index in &mut snapshot.indexes {
            index.counters_since = None;
            index.created_at_latest = None;
        }
        snapshot
    };
    let save = |day| {
        let snapshot = scan(day);
        keep_scan(dir.path(), &snapshot, None, &[]);
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        reports::save(dir.path(), &report).unwrap();
    };
    let assert_start = |day| {
        let mut current = scan(11);
        date_new_indexes(&reports::SavedHistory::new(dir.path(), &roster), &mut current, &[], owner).unwrap();
        let expected = scan(day).taken_at;
        for index in &current.indexes {
            assert_eq!(index.counters_since.as_deref(), Some(expected.as_str()));
            assert_eq!(index.created_at_latest.as_deref(), Some(expected.as_str()));
        }
    };
    save(1);
    save(4);
    assert_start(1);

    // Events can still be read from the cache, but they say nothing about the counter source.
    let gap = scan(4);
    std::fs::write(reports::report_path(dir.path(), &gap.id).unwrap(), b"broken report").unwrap();
    assert!(read(dir.path(), &gap.id).is_some());
    assert_start(11);
    save(9);
    assert_start(9);
}

#[test]
fn observed_index_age_uses_only_consecutive_measurements_of_the_same_counter_source() {
    use culprit_model::{ResolvedServer, identity::ScanReference};

    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let server = mariadb_userstat_demo().server;
    let current = ResolvedServer::open(&server, owner).unwrap();
    let now = "2026-10-11T08:00:00Z";
    let latest = ScanReference::dated("2026-10-09T08:00:00Z");
    let mut switched = server.clone();
    switched.capabilities.push(Capability::PerformanceSchema);
    for (stamp, prior_server, recorded) in [
        ("2026-10-04T08:00:00Z", switched.clone(), true),
        ("2026-10-10T08:00:00Z", server.clone(), false),
        ("2026-10-09T08:00:00Z", server.clone(), false),
        ("invalid", server.clone(), false),
    ] {
        let boundary = ScanReference::dated(stamp);
        let prior = [Some((latest.clone(), server.clone())), Some((boundary.clone(), prior_server))]
            .into_iter()
            .chain(std::iter::from_fn(|| panic!("read past a break in the counter evidence")));
        let mut inputs = Vec::new();
        let start = ages::observed_counter_start(current, now, prior, &mut inputs);
        assert_eq!(start.as_deref(), Some(latest.taken_at.as_str()));
        let mut expected = vec![latest.clone()];
        if recorded {
            expected.push(boundary);
        }
        assert_eq!(inputs, expected);
    }
    let current = ResolvedServer::open(&switched, owner).unwrap();
    let unnecessary = std::iter::from_fn(|| panic!("the current source supplies its own clock"));
    assert_eq!(ages::observed_counter_start(current, now, unnecessary, &mut Vec::new()), None);
}

#[test]
fn index_age_uses_its_database_and_past_scans() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-history-scoped-age-{}", std::process::id()));
    let mut current = demo_of_another_day();
    let bind = |s: &mut Snapshot, host: &str| {
        s.bind_identity(culprit_model::identity::DatabaseIdentity::server(
            s.server.engine.clone(),
            &s.server.database.clone(),
            host,
            5432,
            None,
        ));
    };
    bind(&mut current, "current.invalid");
    current.id = "20261012T080000.000Z".into();
    current.taken_at = "2026-10-12T08:00:00Z".into();
    let index = &current.indexes[0];
    let created = |at: &str| {
        ChangeEvent::new(EventKind::Index, EventSource::Scans, "created", at, "created")
            .action(EventAction::Created)
            .table(index_table(index))
            .object(index.name.clone())
    };
    let mut own = current.clone();
    own.id = "20261010T080000.000Z".into();
    own.taken_at = "2026-10-10T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(own.clone(), &[], &roster, owner).unwrap()).unwrap();
    // The scan kept a creation the database dated.
    let mut dated_creation = created("2026-10-09T08:00:00Z");
    dated_creation.source = EventSource::Database;
    keep_scan(&dir, &own, None, &[dated_creation]);
    let mut foreign = own.clone();
    bind(&mut foreign, "foreign.invalid");
    foreign.id = "20261011T080000.000Z".into();
    foreign.taken_at = "2026-10-11T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(foreign.clone(), &[], &roster, owner).unwrap())
        .unwrap();
    keep_scan(&dir, &foreign, None, &[created(&foreign.taken_at)]);
    let mut future = current.clone();
    future.id = "20261013T080000.000Z".into();
    future.taken_at = "2026-10-13T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(future.clone(), &[], &roster, owner).unwrap())
        .unwrap();
    keep_scan(&dir, &future, Some(&own), &[created(&future.taken_at).between(&own.taken_at)]);
    let references = date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut current, &[], owner).unwrap();
    assert_eq!(current.indexes[0].created_at_latest.as_deref(), Some("2026-10-09T08:00:00Z"));
    assert!(!references.is_empty());
    assert!(references.iter().all(|r| r.scan.id.as_deref() == Some(own.id.as_str())));
    assert!(read(&dir, &own.id).unwrap().inputs[0].database.is_some());
    // A database-dated table alteration before this database's first scan may have created its indexes.
    // A much older scan of another endpoint must not make that evidence disappear.
    foreign.id = "20261001T080000.000Z".into();
    foreign.taken_at = "2026-10-01T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(foreign, &[], &roster, owner).unwrap()).unwrap();
    let alteration =
        ChangeEvent::new(EventKind::Table, EventSource::Database, "table", "2026-10-09T12:00:00Z", "altered")
            .table(index_table(&current.indexes[0]))
            .action(EventAction::Changed);
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut current, &[alteration], owner).unwrap();
    assert_eq!(current.indexes[0].created_at_latest.as_deref(), Some("2026-10-09T12:00:00Z"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_unreadable_saved_scan_is_not_a_clean_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let roster = crate::fixture_admission::fixture_roster();
    let start = epoch("2026-10-10T00:00:00Z").unwrap();
    let end = epoch("2026-10-12T08:00:00Z").unwrap();
    assert!(events(dir.path(), start, end, roster).unwrap().is_empty());
    let file = dir.path().join("20261011T080000.000Z.json");
    for invalid in [r#"{"snapshot":null}"#, r#"{"snapshot":{"server":false}}"#, "{"] {
        std::fs::write(&file, invalid).unwrap();
        assert!(events(dir.path(), start, end, roster).is_err());
    }
}

#[test]
fn missing_event_sidecar_recovers_database_recorded_changes_from_the_report() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-history-recorded-recovery-{}", std::process::id()));
    let mut current = demo();
    current.id = "20261012T080000.000Z".into();
    current.taken_at = "2026-10-12T08:00:00Z".into();
    let mut report = culprit_core::analysis::analyze_admitted(current.clone(), &[], &roster, owner).unwrap();
    let event = ChangeEvent::new(
        EventKind::Table,
        EventSource::Database,
        "procedure",
        "2026-10-11T08:00:00Z",
        "a dated alteration",
    )
    .table(EventTable::new("public", "procedure"))
    .action(EventAction::Changed);
    report.evidence.as_mut().unwrap().recorded_changes.push(event.clone());
    reports::save(&dir, &report).unwrap();
    let start = epoch("2026-10-10T00:00:00Z").unwrap();
    let end = epoch(&current.taken_at).unwrap();
    assert!(
        events(&dir, start, end, crate::fixture_admission::fixture_roster()).unwrap().iter().any(|e| e.id == event.id)
    );
    assert!(read(&dir, &current.id).unwrap().events.iter().any(|e| e.id == event.id));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn userstat_history_stops_at_a_different_database() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MYSQL).unwrap();
    let dir = std::env::temp_dir().join(format!("culprit-history-userstat-scope-{}", std::process::id()));
    let mut relabelled = demo();
    relabelled.server.engine = engine_ids::MYSQL;
    relabelled.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        engine_ids::MYSQL,
        &relabelled.server.database.clone(),
        "current.invalid",
        3306,
        None,
    ));
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&relabelled, &roster).err(),
        Some(culprit_model::EngineRefusal::UnknownEngine { tag: "postgres".into() }),
    );
    let mut current = mariadb_userstat_demo();
    current.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        engine_ids::MYSQL,
        &current.server.database.clone(),
        "current.invalid",
        3306,
        None,
    ));
    current.id = "20261012T080000.000Z".into();
    current.taken_at = "2026-10-12T08:00:00Z".into();
    let mut old = current.clone();
    old.id = "20261010T080000.000Z".into();
    old.taken_at = "2026-10-10T08:00:00Z".into();
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(old.clone(), &[], &roster, owner).unwrap()).unwrap();
    old.id = "20261011T080000.000Z".into();
    old.taken_at = "2026-10-11T08:00:00Z".into();
    old.bind_identity(culprit_model::identity::DatabaseIdentity::server(
        engine_ids::MYSQL,
        &old.server.database.clone(),
        "foreign.invalid",
        3306,
        None,
    ));
    reports::save(&dir, &culprit_core::analysis::analyze_admitted(old, &[], &roster, owner).unwrap()).unwrap();
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut current, &[], owner).unwrap();
    assert!(current.indexes.iter().all(|i| i.counters_since.as_deref() == Some(current.taken_at.as_str())));
    std::fs::remove_dir_all(dir).unwrap();
}

fn mssql_demo() -> Snapshot {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Two scans of the SQL Server demo six hours apart, the server up all along.
fn two_scans() -> (Snapshot, Snapshot) {
    let mut before = mssql_demo();
    before.id = "20261011T060000.000Z".into();
    before.taken_at = "2026-10-11T06:00:00Z".into();
    before.server.started_at = Some("2026-09-01T00:00:00Z".into());
    let mut after = before.clone();
    after.id = "20261011T120000.000Z".into();
    after.taken_at = "2026-10-11T12:00:00Z".into();
    for i in after.indexes.iter_mut() {
        i.reads = i.reads.map(|r| r + 10.0);
    }
    (before, after)
}

fn sql_server_access() -> culprit_model::engine_access::EngineAccess {
    culprit_model::engine_access::EngineAccess::admitted(crate::fixture_admission::fixture_engine(engine_ids::MSSQL))
}

/// Both names used to flatten to "a.b.c", even though each catalog has two distinct tables.
fn scans_with_dotted_names() -> (Snapshot, Snapshot) {
    let (mut before, mut after) = two_scans();
    let source = before.indexes.iter().find(|index| !index.is_primary_key).unwrap().clone();
    let table = before.tables.iter().find(|t| t.schema == source.schema && t.name == source.table).unwrap().clone();
    before.tables.clear();
    before.indexes.clear();
    for (schema, name) in [("a.b", "c"), ("a", "b.c")] {
        let mut row = table.clone();
        row.schema = schema.into();
        row.name = name.into();
        row.counters_since = None;
        row.last_analyze = None;
        before.tables.push(row);
        let mut index = source.clone();
        index.schema = schema.into();
        index.table = name.into();
        index.name = "ix.events".into();
        index.reads = Some(120.0);
        index.created_at_latest = None;
        index.counters_since = None;
        before.indexes.push(index);
    }
    after.tables.clone_from(&before.tables);
    after.indexes.clone_from(&before.indexes);
    (before, after)
}

#[test]
fn dotted_table_resets_keep_distinct_ids_and_only_date_their_own_counters() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    for affected in [[true, false], [false, true], [true, true]] {
        let dir = tempfile::tempdir().unwrap();
        let (before, mut after) = scans_with_dotted_names();
        for (index, reset) in after.indexes.iter_mut().zip(affected) {
            if reset {
                index.reads = Some(0.0);
            }
        }
        let changes = diff_in(Some(&before), &after, vec![], access);
        keep_scan(dir.path(), &after, Some(&before), &changes);
        let recorded = read(dir.path(), &after.id).unwrap().events;
        assert_eq!(recorded, changes);
        let resets: Vec<_> = recorded.iter().filter(|event| is_usage_reset(event)).collect();
        assert_eq!(resets.len(), affected.iter().filter(|&&reset| reset).count());
        if resets.len() == 2 {
            assert_ne!(resets[0].id, resets[1].id);
            assert_ne!(resets[0].title.text(), resets[1].title.text());
        }
        date_new_indexes(&reports::SavedHistory::new(dir.path(), &roster), &mut after, &recorded, owner).unwrap();
        for ((index, table), reset) in after.indexes.iter().zip(&after.tables).zip(affected) {
            let owner = index_table(index);
            let belongs = resets.iter().any(|event| event.table.as_ref() == Some(&owner));
            assert_eq!(belongs, reset);
            let expected = reset.then_some(after.taken_at.as_str());
            assert_eq!(index.counters_since.as_deref(), expected);
            assert_eq!(index.created_at_latest.as_deref(), expected);
            assert_eq!(table.counters_since.as_deref(), expected);
        }
    }
}

#[test]
fn a_recorded_clock_only_dates_the_matching_dotted_index_and_preserves_its_peer() {
    let access = sql_server_access();
    let (mut before, after) = scans_with_dotted_names();
    before.indexes.clear();
    let created = "2026-10-11T08:30:00Z";
    let recorded_table = EventTable::new("A.B", "C");
    let recorded = ChangeEvent::new(
        EventKind::Index,
        EventSource::Database,
        &recorded_table.object_subject("IX.EVENTS"),
        created,
        "recorded",
    )
    .table(recorded_table)
    .object("IX.EVENTS")
    .action(EventAction::Created);
    let changes = diff_in(Some(&before), &after, vec![recorded], access);
    let indexes: Vec<_> = changes.iter().filter(|event| event.kind == EventKind::Index).collect();
    assert_eq!(indexes.len(), 2);
    let dated = indexes.iter().find(|event| event.source == EventSource::Database).unwrap();
    let inferred = indexes.iter().find(|event| event.source == EventSource::Scans).unwrap();
    assert_eq!(dated.table.as_ref(), Some(&index_table(&after.indexes[0])));
    assert_eq!(dated.at, created);
    assert_eq!(dated.id, format!(r#"index:"a.b".c."ix.events":{created}"#));
    assert!(dated.after.is_none());
    assert_eq!(inferred.table.as_ref(), Some(&index_table(&after.indexes[1])));
    assert_eq!(inferred.at, after.taken_at);
    assert_eq!(inferred.id, format!(r#"index:a."b.c"."ix.events":{}"#, after.taken_at));
    assert_eq!(inferred.after.as_deref(), Some(before.taken_at.as_str()));
    assert_eq!(latest_creation(&after.indexes[0], &changes, None).as_deref(), Some(created));
    assert_eq!(latest_creation(&after.indexes[1], &changes, None).as_ref(), Some(&after.taken_at));
}

#[test]
fn adding_a_foreign_key_does_not_make_an_existing_index_new() {
    let access = sql_server_access();
    let (mut before, after) = two_scans();
    let added = before.foreign_keys.remove(0);
    let table = EventTable::new(&added.schema, &added.table);
    let index = after.indexes.iter().find(|index| table.matches(&index.schema, &index.table)).unwrap();
    let changes = diff_in(Some(&before), &after, vec![], access);
    assert!(changes.iter().any(|event| {
        event.kind == EventKind::Table
            && event.action == Some(EventAction::Created)
            && event.table.as_ref() == Some(&table)
            && event.object.as_ref() == Some(&added.name)
    }));
    assert_eq!(latest_creation(index, &changes, None), None);

    before.tables.retain(|row| !table.matches(&row.schema, &row.name));
    before.indexes.retain(|row| !table.matches(&row.schema, &row.table));
    let created = diff_in(Some(&before), &after, vec![], access);
    assert_eq!(latest_creation(index, &created, None).as_ref(), Some(&after.taken_at));
}

#[test]
fn statistics_match_qualified_query_components_and_keep_unqualified_candidates() {
    let access = sql_server_access();
    let (before, mut after) = scans_with_dotted_names();
    for row in &mut after.tables {
        row.last_analyze = Some("2026-10-11T08:30:00Z".into());
    }
    for (sql, expected) in [
        ("SELECT * FROM [a.b].[c]", Some(EventTable::new("a.b", "c"))),
        ("SELECT * FROM [A].[B.C]", Some(EventTable::new("a", "b.c"))),
        ("SELECT * FROM [b.c]", Some(EventTable::new("a", "b.c"))),
        ("SELECT * FROM [foreign].[b.c]", None),
    ] {
        let queries = &mut after.workload.as_mut().unwrap().queries;
        queries.truncate(1);
        queries[0].text = sql.into();
        let changes = diff_in(Some(&before), &after, vec![], access);
        let statistics: Vec<_> = changes.iter().filter(|event| event.kind == EventKind::Statistics).collect();
        assert_eq!(statistics.len(), usize::from(expected.is_some()), "{sql}");
        assert_eq!(statistics.first().and_then(|event| event.table.as_ref()), expected.as_ref(), "{sql}");
    }
}

#[test]
fn usage_counters_that_started_over_date_their_indexes() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    // The database went offline (AUTO_CLOSE, a failover) between two scans: SQL Server dropped every index's usage
    // row, though the server never restarted.
    let (before, mut after) = two_scans();
    for i in after.indexes.iter_mut() {
        (i.reads, i.writes, i.seeks, i.scans, i.lookups) = (Some(0.0), Some(0.0), Some(0.0), Some(0.0), Some(0.0));
    }
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let events = diff_in(Some(&before), &after, Vec::new(), access);
    let reset: Vec<&ChangeEvent> = events.iter().filter(|e| is_usage_reset(e)).collect();
    assert_eq!(reset.len(), 1, "one event for the whole database: {events:?}");
    assert_eq!((reset[0].table.as_ref(), reset[0].after.as_deref()), (None, Some("2026-10-11T06:00:00Z")));

    let dir = std::env::temp_dir().join(format!("culprit-history-usage-reset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    date_new_indexes(&reports::SavedHistory::new(&dir, &roster), &mut after, &events, owner).unwrap();
    for i in &after.indexes {
        // Counted only since the latest they can have started over: not unread for a month.
        assert_eq!(i.counters_since.as_deref(), Some("2026-10-11T12:00:00Z"), "{}", i.name);
        assert_eq!(i.created_at_latest.as_deref(), Some("2026-10-11T12:00:00Z"), "{}", i.name);
    }
    assert!(after.tables.iter().all(|t| t.counters_since.as_deref() == Some("2026-10-11T12:00:00Z")));
    let _ = std::fs::remove_dir_all(&dir);

    // One table altered (MySQL resets its index counters): only that table's indexes.
    let (before, mut after) = two_scans();
    let altered = index_table(after.indexes.iter().find(|i| i.reads.unwrap_or(0.0) > 100.0).unwrap());
    for i in after.indexes.iter_mut().filter(|i| altered.matches(&i.schema, &i.table)) {
        i.reads = Some(1.0);
    }
    let events = diff_in(Some(&before), &after, Vec::new(), access);
    let reset: Vec<&ChangeEvent> = events.iter().filter(|e| is_usage_reset(e)).collect();
    assert_eq!(reset.len(), 1);
    assert_eq!(reset[0].table.as_ref(), Some(&altered));
    let mut on_table = after.indexes.iter().find(|i| altered.matches(&i.schema, &i.table)).unwrap().clone();
    assert_eq!(latest_creation(&on_table, &events, None).as_deref(), Some("2026-10-11T12:00:00Z"));
    on_table.schema = "elsewhere".into();
    assert_eq!(latest_creation(&on_table, &events, None), None);

    // A restart starts every counter over, and the server's start time already says so.
    let (before, mut after) = two_scans();
    after.server.started_at = Some("2026-10-11T09:00:00Z".into());
    for i in after.indexes.iter_mut() {
        i.reads = Some(0.0);
    }
    assert!(!diff_in(Some(&before), &after, Vec::new(), access).iter().any(is_usage_reset));
    // Counters that only grew say nothing.
    let (before, after) = two_scans();
    assert!(!diff_in(Some(&before), &after, Vec::new(), access).iter().any(is_usage_reset));
}

#[test]
fn a_replicas_usage_counters_are_set_aside() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let mut s = mssql_demo();
    set_aside_replica_usage(&mut s, owner);
    assert!(s.server.has(Capability::IndexUsage), "not a replica: untouched");
    assert!(s.indexes.iter().any(|i| i.reads.is_some()));

    s.settings.push(culprit_model::catalog::Setting {
        name: culprit_model::catalog::REPLICA_SETTING.into(),
        value: "readable-secondary".into(),
        default_value: None,
        scope: "database".into(),
    });
    set_aside_replica_usage(&mut s, owner);
    assert!(!s.server.has(Capability::IndexUsage));
    let missing = s.server.missing.iter().find(|m| m.capability == Capability::IndexUsage).unwrap();
    assert!(missing.reason.text().contains("readable secondary"), "{}", missing.reason);
    assert!(s.indexes.iter().all(|i| i.reads.is_none() && i.writes.is_none()));
    let report = culprit_core::analysis::analyze_admitted(s, &[], &roster, owner).unwrap();
    assert!(!report.findings.iter().any(|f| f.check == "unused-index"));
}

#[test]
fn an_index_is_dated_only_when_something_says_it_may_be_new() {
    let s = demo();
    let i = s.indexes.iter().find(|i| !i.is_primary_key).unwrap();
    let table = index_table(i);
    let created_index = || {
        ChangeEvent::new(
            EventKind::Index,
            EventSource::Scans,
            &table.object_subject(&i.name),
            "2026-10-09T12:00:00Z",
            "t",
        )
        .action(EventAction::Created)
        .table(table.clone())
        .object(i.name.clone())
    };
    let first_scan = epoch("2026-10-05T00:00:00Z");

    // Nothing says so: as old as its counters.
    assert_eq!(latest_creation(i, &[], first_scan), None);
    // A scan saw its table without it.
    let created = created_index().between("2026-10-09T06:00:00Z");
    assert_eq!(latest_creation(i, &[created], first_scan).as_deref(), Some("2026-10-09T12:00:00Z"));
    // Another index on the table appearing says nothing about this one.
    let mut other = created_index();
    other.object = Some("ix_something_else".into());
    assert_eq!(latest_creation(i, &[other], first_scan), None);
    // The database dated a change to its table before the first scan: the index may be what changed.
    let altered = |at: &str| {
        ChangeEvent::new(EventKind::Table, EventSource::Database, &table.qualified(), at, "t")
            .action(EventAction::Changed)
            .table(table.clone())
    };
    assert_eq!(
        latest_creation(i, &[altered("2026-10-04T20:00:00Z")], first_scan).as_deref(),
        Some("2026-10-04T20:00:00Z")
    );
    assert_eq!(latest_creation(i, &[altered("2026-10-04T20:00:00Z")], None).as_deref(), Some("2026-10-04T20:00:00Z"));
    // After it, the scans were watching: a new index would have been seen appearing.
    assert_eq!(latest_creation(i, &[altered("2026-10-08T20:00:00Z")], first_scan), None);
}

#[test]
fn scans_notice_schema_settings_and_restarts() {
    let mut before = demo();
    before.taken_at = "2026-10-11T10:00:00Z".into();
    before.server.started_at = Some("2026-10-01T00:00:00Z".into());
    let mut after = before.clone();
    after.taken_at = "2026-10-11T12:00:00Z".into();
    after.server.started_at = Some("2026-10-11T11:30:00Z".into());
    let dropped = after.indexes.iter().position(|i| !i.is_primary_key).unwrap();
    let gone = after.indexes.remove(dropped);
    let first_table = after.tables[0].clone();
    after.columns.push(culprit_model::catalog::ColumnInfo {
        schema: first_table.schema.clone(),
        table: first_table.name.clone(),
        name: "archived_at".into(),
        data_type: "timestamptz".into(),
        nullable: true,
        default: None,
        generated: false,
        ordinal: 99,
    });
    let setting = after.settings[0].name.clone();
    after.settings[0].value = "something else".into();
    let recorded = vec![
        ChangeEvent::new(
            EventKind::Setting,
            EventSource::Database,
            "reload",
            "2026-10-11T11:00:00Z",
            "Configuration reloaded",
        )
        .action(EventAction::Changed),
    ];
    let id = after.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    let events = diff_in(Some(&before), &after, recorded, access);
    let find = |kind: EventKind| events.iter().filter(move |e| e.kind == kind);
    let index = find(EventKind::Index).next().expect("the dropped index");
    assert_eq!(index.title.text(), format!("Index {} was dropped from {}", gone.name, gone.qualified_table()));
    assert_eq!(index.after.as_deref(), Some("2026-10-11T10:00:00Z"), "noticed between the two scans");
    assert_eq!(index.action, Some(EventAction::Dropped));
    let column = find(EventKind::Table).next().expect("the added column");
    assert!(column.title.text().contains("added archived_at timestamptz"), "{}", column.title);
    let set = find(EventKind::Setting).next().expect("the changed setting");
    assert!(set.title.text().starts_with(&format!("{setting} changed from")), "{}", set.title);
    assert_eq!(set.at, "2026-10-11T11:00:00Z", "the reload dates it");
    assert_eq!(set.source, EventSource::Database);
    assert_eq!(find(EventKind::Setting).count(), 1, "the reload itself is folded into the change it explains");
    let restart = find(EventKind::Restart).next().expect("the restart");
    assert_eq!(restart.at, "2026-10-11T11:30:00Z");
    // Nothing changed: nothing to say.
    let mut again = after.clone();
    again.taken_at = "2026-10-11T13:00:00Z".into();
    assert!(diff_in(Some(&after), &again, vec![], access).iter().all(|e| e.kind == EventKind::Statistics));
}

/// The index list of one scan failed. No index came or went, and one that appeared around that scan isn't an old one.
#[test]
fn an_index_list_that_was_not_read_drops_nothing_and_dates_only_what_is_new() {
    let dir = tempfile::tempdir().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&engine_ids::POSTGRES).unwrap();
    let mut full = demo();
    full.indexes.iter_mut().for_each(|index| index.counters_since = None);
    let position = full.indexes.iter().position(|index| !index.is_primary_key).unwrap();
    let new = full.indexes.remove(position);
    let mut previous = None;
    let mut scan = |hour: u32, change: &dyn Fn(&mut Snapshot)| {
        let mut snapshot = full.clone();
        snapshot.id = format!("20261010T{hour:02}0000.000Z");
        snapshot.taken_at = format!("2026-10-10T{hour:02}:00:00Z");
        change(&mut snapshot);
        let access = culprit_model::engine_access::EngineAccess::admitted(engine);
        let changes = diff_in(previous.as_ref(), &snapshot, Vec::new(), access);
        reports::save(dir.path(), &crate::fixture_admission::analyze_fixture(snapshot.clone())).unwrap();
        keep_scan(dir.path(), &snapshot, previous.as_ref(), &changes);
        previous = Some(snapshot.clone());
        (snapshot, changes)
    };
    scan(8, &|_| {});
    let unread = |snapshot: &mut Snapshot| {
        snapshot.indexes.clear();
        let source = snapshot.sources.iter_mut().find(|source| source.source == "indexes").unwrap();
        (source.state, source.reason) =
            (culprit_model::SourceState::Unavailable, Some(culprit_model::LocalizedText::engine("timed out")));
    };
    for (_, changes) in [scan(9, &unread), scan(10, &|snapshot| snapshot.indexes.push(new.clone()))] {
        let told: Vec<_> = changes.iter().filter(|event| event.kind != EventKind::Statistics).collect();
        let [gap] = told.as_slice() else { panic!("{told:?}") };
        assert_eq!((gap.kind, gap.object.as_deref()), (EventKind::NotCompared, Some("indexes")));
    }
    let (mut current, _) = scan(11, &|snapshot| snapshot.indexes.push(new.clone()));
    date_new_indexes(&reports::SavedHistory::new(dir.path(), &roster), &mut current, &[], engine).unwrap();
    let dated: Vec<_> =
        current.indexes.iter().filter_map(|index| Some((&index.name, index.created_at_latest.as_deref()?))).collect();
    assert_eq!(dated, [(&new.name, "2026-10-10T10:00:00Z")]);
}

#[test]
fn missing_table_data_is_not_a_mass_drop() {
    let before = demo();
    let mut after = before.clone();
    after.taken_at = "2099-01-01T00:00:00Z".into();
    after.tables.clear();
    after.indexes.clear();
    let id = after.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    assert!(
        diff_in(Some(&before), &after, vec![], access)
            .iter()
            .all(|e| !matches!(e.kind, EventKind::Table | EventKind::Index))
    );
}

#[test]
fn scans_notice_foreign_key_constraint_and_trigger_changes() {
    let mut before = demo();
    before.taken_at = "2026-10-11T10:00:00Z".into();
    before.foreign_keys[0].delete_rule = Some("NO ACTION".into());

    let mut after = before.clone();
    after.taken_at = "2026-10-11T12:00:00Z".into();
    after.foreign_keys[0].delete_rule = Some("CASCADE".into());
    after.constraints.push(culprit_model::catalog::ConstraintIssue {
        schema: "public".into(),
        table: "orders".into(),
        name: "ck_orders_total".into(),
        kind: culprit_model::catalog::ConstraintKind::Check,
        disabled: false,
        inheritance_child: false,
    });
    let orders = after.tables.iter_mut().find(|t| t.name == "orders").unwrap();
    orders.storage.get_or_insert_with(Default::default).options.push("trigger=trg_orders_audit:IU".into());

    let id = after.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    let events = diff_in(Some(&before), &after, vec![], access);
    let orders = EventTable::new("public", "orders");
    assert!(
        events.iter().any(|e| {
            e.kind == EventKind::Table
                && e.table.as_ref() == Some(&orders)
                && e.title.text().contains("changed ON DELETE rule")
                && e.detail.as_ref().map(culprit_model::LocalizedText::text)
                    == Some("ON DELETE NO ACTION → ON DELETE CASCADE")
        }),
        "{events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.kind == EventKind::Table
                && e.table.as_ref() == Some(&orders)
                && e.title.text().contains("Constraint ck_orders_total on public.orders is NOT VALID / untrusted")
        }),
        "{events:?}"
    );
    let trig_event = events
        .iter()
        .find(|e| e.kind == EventKind::Code && e.object.as_deref() == Some("trg_orders_audit"))
        .expect("trigger event");
    assert_eq!(trig_event.title.text(), "Trigger trg_orders_audit was created on public.orders");
    assert_eq!(trig_event.table.as_ref(), Some(&orders));
    assert_eq!(trig_event.detail.as_ref().map(culprit_model::LocalizedText::text), Some("INSERT OR UPDATE"));

    let recorded_trig = ChangeEvent::new(
        EventKind::Code,
        EventSource::Database,
        "public.trg_orders_audit",
        "2026-10-11T10:30:00Z",
        "Trigger trg_orders_audit on public.orders was created",
    )
    .action(EventAction::Created)
    .table(orders)
    .object("trg_orders_audit");
    let merged = diff_in(Some(&before), &after, vec![recorded_trig], access);
    let code_events: Vec<&ChangeEvent> = merged.iter().filter(|e| e.kind == EventKind::Code).collect();
    assert_eq!(code_events.len(), 1, "recorded trigger event should date the scan-diffed trigger event");
    assert_eq!(code_events[0].at, "2026-10-11T10:30:00Z");
    assert_eq!(code_events[0].source, EventSource::Database);
    assert_eq!(code_events[0].detail.as_ref().map(culprit_model::LocalizedText::text), Some("INSERT OR UPDATE"));
}

#[test]
fn compact_saved_reports_preserve_event_authority_and_raw_words_for_another_reader_locale() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let owner = roster.require(&engine_ids::POSTGRES).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut report = culprit_core::analysis::analyze_admitted(demo(), &[], &roster, owner).unwrap();
    let catalog = culprit_model::i18n::scope("en", || {
        ChangeEvent::new(
            EventKind::Restart,
            EventSource::Database,
            "native-instance",
            &report.snapshot.taken_at,
            culprit_model::message!("engine.history.restarted"),
        )
        .detail(culprit_model::message!("engine.history.restart_detail"))
    });
    let raw = ChangeEvent::new(
        EventKind::Mark,
        EventSource::Mark,
        "native-mark",
        &report.snapshot.taken_at,
        "engine.history.restarted",
    )
    .detail("raw <native> detail");
    report.evidence.as_mut().unwrap().recorded_changes = vec![catalog.clone(), raw.clone()];
    reports::save(dir.path(), &report).unwrap();
    let saved = dir.path().join(format!("{}.json", report.snapshot.id));
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    let events = &value["_culprit_store"]["recorded_changes"];
    assert_eq!(events[0]["title"]["text"], "");
    assert_eq!(events[0]["detail"]["text"], "");
    assert_eq!(events[1]["title"]["text"], raw.title.text());
    let french = culprit_model::i18n::scope("fr", || reports::load(&saved).unwrap());
    let events = &french.evidence.as_ref().unwrap().recorded_changes;
    assert_ne!(events[0].title.text(), catalog.title.text());
    assert_eq!(events[0].title.source(), catalog.title.source());
    assert_eq!(events[0].id, catalog.id);
    assert_eq!(events[0].at, catalog.at);
    assert_eq!(events[0].source, catalog.source);
    assert_eq!(events[1], raw);
    let english = culprit_model::i18n::scope("en", || reports::load(&saved).unwrap());
    assert_eq!(english.evidence.as_ref().unwrap().recorded_changes, vec![catalog, raw]);
}
