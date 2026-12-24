//! What the deadlock tile says of the deadlocks that were read, counted or missed.
use super::*;
use crate::views::dashboard::tests::{Report, flagged};
use culprit_check_kit::test_support::{
    ScanFixture,
    profile::{PROFILE, capabilities},
};
use culprit_model::{EngineAbilities, MeasurementScope, Profile, Severity, profile::CapabilityProfile};

const fn with(sessions: bool, deadlocks: bool) -> CapabilityProfile {
    let plain = capabilities(false);
    CapabilityProfile { abilities: EngineAbilities { sessions, deadlocks, ..plain.abilities }, ..plain }
}

const RECORDS: CapabilityProfile = with(true, true);
const NO_SESSIONS: CapabilityProfile = with(false, false);
static READS_DEADLOCKS: Profile = Profile { capabilities: &RECORDS, ..PROFILE };
static OPENS_FILES: Profile = Profile { capabilities: &NO_SESSIONS, ..PROFILE };

fn tile_on(profile: &'static Profile, deadlocks: Option<&DeadlockReport>, note: Option<&str>) -> Tile {
    let mut report = Report { scan: ScanFixture::of(profile).admit(), findings: Vec::new() };
    report.findings.push(flagged(DashboardSignalSlot::Deadlocks, "deadlocks", Severity::High));
    let fields = report.scan.base().fields();
    super::deadlocks(DeadlocksTileInput {
        deadlocks,
        server: &fields.server,
        taken_at: ScanFixture::TAKEN_AT,
        access: EngineAccess::admitted(report.scan.engine()),
        collector_note: note.map(str::to_owned),
        findings: &report.evidence(),
    })
}

fn read(deadlocks: Vec<Deadlock>) -> DeadlockReport {
    DeadlockReport {
        scope: Some(MeasurementScope::Database),
        source: "the server log".into(),
        since_hours: 24.0,
        deadlocks,
        ..Default::default()
    }
}

fn deadlock(at: Option<&str>, pattern: DeadlockPattern, objects: &[&str]) -> Deadlock {
    let mut found = Deadlock::new("source", at.map(str::to_owned), Vec::new(), Vec::new());
    found.pattern = pattern;
    found.objects = objects.iter().map(|name| (*name).to_owned()).collect();
    found
}

fn says(deadlocks: Vec<Deadlock>) -> String {
    tile_on(&READS_DEADLOCKS, Some(&read(deadlocks)), None).takeaway
}

const NOON: Option<&str> = Some("2026-10-11T11:00:00Z");
const LATER: Option<&str> = Some("2026-10-11T11:30:00Z");

/// Deadlocks of one kind on the same tables are one problem.
#[test]
fn deadlocks_of_one_kind_are_counted_together() {
    use DeadlockPattern::{LockConversion, OppositeOrder};
    let order = |at, objects: &[&str]| deadlock(at, OppositeOrder, objects);
    let conversion = |objects: &[&str]| deadlock(NOON, LockConversion, objects);
    let orders = ["app.orders"];
    for (deadlocks, start, table) in [
        (vec![order(NOON, &[])], "One deadlock in", false),
        (vec![order(NOON, &orders)], "One deadlock in", true),
        (vec![order(NOON, &[]), order(LATER, &[])], "2 deadlocks in", false),
        (vec![order(NOON, &orders), order(LATER, &orders)], "2 deadlocks in", true),
        (vec![order(NOON, &[]), order(LATER, &[]), conversion(&[])], "3 deadlocks in", false),
        (vec![order(NOON, &orders), order(LATER, &orders), conversion(&[])], "3 deadlocks in", true),
    ] {
        let said = says(deadlocks);
        assert!(said.starts_with(start) && said.contains("app.orders") == table, "{said}");
    }
    assert!(says(vec![order(NOON, &[]), order(LATER, &[])]).contains(", all "));
    let three = says(vec![order(NOON, &[]), order(LATER, &[]), conversion(&[])]);
    assert!(three.contains("2 of them the same"), "{three}");
    let different = says(vec![order(NOON, &orders), conversion(&orders)]);
    assert!(different.contains("each a different kind"), "{different}");
}

/// A report without a time can't be placed in the last day.
#[test]
fn only_dated_deadlocks_count() {
    let undated = || deadlock(None, DeadlockPattern::OppositeOrder, &[]);
    let dated = || deadlock(NOON, DeadlockPattern::OppositeOrder, &[]);
    assert_eq!(says(vec![undated()]), t!("view.dashboard.deadlocks.undated"));
    let tile = tile_on(&READS_DEADLOCKS, Some(&read(vec![undated(), dated()])), None);
    assert!(tile.takeaway.starts_with("One deadlock in"), "{}", tile.takeaway);
    assert_eq!(tile.metrics[0].value, Some(1.0));
    assert_eq!((tile.items.len(), tile.status), (1, severity_status(Severity::High)));
    assert_eq!(says(vec![]), t!("view.dashboard.deadlocks.none", when = last(24.0)));
}

/// Some engines count deadlocks and keep nothing else.
#[test]
fn a_count_alone_is_shown() {
    let counted = |count, since: Option<&str>| {
        let report =
            DeadlockReport { counted: Some(count), counted_since: since.map(str::to_owned), ..read(Vec::new()) };
        let tile = tile_on(&PROFILE, Some(&report), None);
        (tile.status, tile.takeaway)
    };
    assert_eq!(counted(0.0, None), (TileStatus::Good, t!("view.dashboard.deadlocks.none_counted")));
    let (status, said) = counted(1.0, Some(ScanFixture::WINDOW_START));
    assert_eq!(status, severity_status(Severity::High));
    assert!(said.contains("1 deadlock in the"), "{said}");
}

/// The same missing report means three things: not kept, not read this time, or none to read.
#[test]
fn a_missing_report_is_explained_by_what_the_engine_can_do() {
    let tile = |profile, note| tile_on(profile, None, note);
    let unavailable = tile(&PROFILE, None);
    assert_eq!(unavailable.takeaway, t!("view.dashboard.deadlocks.unavailable"));
    let unread = tile(&READS_DEADLOCKS, None);
    assert_eq!(unread.takeaway, t!("view.dashboard.deadlocks.not_read"));
    assert_eq!(unread.detail, Some(t!("view.dashboard.deadlocks.scan_again")));
    assert_eq!(tile(&READS_DEADLOCKS, Some("no right")).detail.as_deref(), Some("no right"));
    let engine = PROFILE.label();
    assert_eq!(tile(&OPENS_FILES, None).takeaway, t!("view.dashboard.deadlocks.serverless", engine = engine));
    let elsewhere = DeadlockReport { scope: Some(MeasurementScope::Server), ..read(Vec::new()) };
    let tile = tile_on(&READS_DEADLOCKS, Some(&elsewhere), None);
    assert_eq!((tile.status, tile.takeaway), (TileStatus::Unavailable, t!("evidence.deadlocks.database_scope")));
}
