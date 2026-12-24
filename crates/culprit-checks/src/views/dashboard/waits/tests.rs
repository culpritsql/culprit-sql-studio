//! What the waiting tile leads with, when it needs a look, and what it says without a measurement.
use super::*;
use crate::views::dashboard::tests::Report;
use culprit_check_kit::{
    test_support::{
        ScanFixture,
        profile::{ID, PROFILE, capabilities},
    },
    wait_policy::DashboardWaitPolicy::{InstrumentedWaits, Unavailable, WaitCounters},
};
use culprit_model::{
    EngineAbilities, Profile, SourceState, capability::MissingCapability, profile::CapabilityProfile,
    workload::Workload,
};

const COUNTERS: DashboardWaitPolicy = WaitCounters { database_only: |_| false };
const INSTRUMENTS: DashboardWaitPolicy =
    InstrumentedWaits { slow_log_locks: |family, total| format!("{family}: {total} ms of locks") };

fn category(key: WaitClass, share: f64) -> WaitCategory {
    WaitCategory {
        mechanisms: Vec::new(),
        key,
        label: key.key().into(),
        wait_ms: share * 1_000.0,
        share,
        top_wait: None,
        meaning: String::new(),
        detail: None,
        queries: Vec::new(),
        attribution: None,
    }
}

fn waited(scope: WaitScope, total_ms: Option<f64>, categories: &[(WaitClass, f64)]) -> WaitsReport {
    WaitsReport {
        engine: ID,
        scope,
        source: "the server's counters.".into(),
        total_ms,
        categories: categories.iter().map(|&(key, share)| category(key, share)).collect(),
        notes: Vec::new(),
        activity: None,
    }
}

/// The tile of a scan whose statements were counted over ten days.
fn tile_of(scan: ScanFixture, policy: DashboardWaitPolicy, waits: Option<&WaitsReport>) -> Tile {
    let report = Report { scan: scan.admit(), findings: Vec::new() };
    let mut readings = report.readings();
    readings.wait_policy = policy;
    readings.waits(waits, report.scan.base().fields().workload.as_ref())
}

fn scan() -> ScanFixture {
    ScanFixture::healthy().query("q", "SELECT 1", |_| {})
}

fn tile(waits: &WaitsReport) -> Tile {
    tile_of(scan(), COUNTERS, Some(waits))
}

#[test]
fn a_second_kind_of_waiting_is_named_from_a_twentieth() {
    use WaitClass::{Io, Lock, Other};
    let said = |categories: &[(WaitClass, f64)]| tile(&waited(WaitScope::Statements, Some(1.0), categories)).takeaway;
    let then = said(&[(Io, 0.9), (Lock, 0.05)]);
    assert!(then.contains("disk reads") && then.contains("locks"), "{then}");
    let alone = said(&[(Io, 0.9), (Lock, 0.049)]);
    assert!(alone.contains("disk reads") && !alone.contains("locks"), "{alone}");
    let family = PROFILE.label();
    let partly = said(&[(Other, 0.6), (Io, 0.4)]);
    assert!(partly.contains("io accounts for") && partly.contains(&format::percent(0.6)), "{partly}");
    assert_eq!(said(&[(Other, 1.0)]), t!("view.dashboard.waits.unnamed", family = family));
}

/// The kind that has a name explains the tile, also when most of the time has none.
#[test]
fn the_named_kind_is_explained() {
    let mut waits = waited(WaitScope::Statements, Some(1.0), &[(WaitClass::Other, 0.6), (WaitClass::Io, 0.4)]);
    waits.categories[0].detail = Some("no name".into());
    waits.categories[1].detail = Some("three statements read from disk".into());
    assert_eq!(tile(&waits).detail.as_deref(), Some("three statements read from disk"));
    waits.categories[1].detail = None;
    assert!(tile(&waits).detail.is_some_and(|detail| detail != "no name"));
}

/// A quarter of the waiting, and a minute of it a day.
#[test]
fn contention_needs_a_share_and_an_amount() {
    use WaitClass::{Io, Latch, Lock, Memory};
    const TEN_MINUTES: f64 = 600_000.0;
    let status =
        |scope, total: Option<f64>, categories: &[(WaitClass, f64)]| tile(&waited(scope, total, categories)).status;
    let statements = |total, categories: &[_]| status(WaitScope::Statements, Some(total), categories);
    assert_eq!(statements(4.0 * TEN_MINUTES, &[(Io, 0.75), (Lock, 0.25)]), TileStatus::Watch);
    assert_eq!(
        statements(4.0 * TEN_MINUTES, &[(Io, 0.75), (Lock, 0.125), (Latch, 0.0625), (Memory, 0.0625)]),
        TileStatus::Watch
    );
    assert_eq!(statements(40.0 * TEN_MINUTES, &[(Io, 0.76), (Lock, 0.24)]), TileStatus::Info);
    assert_eq!(statements(4.0 * TEN_MINUTES - 8.0, &[(Io, 0.75), (Lock, 0.25)]), TileStatus::Info);
    assert_eq!(status(WaitScope::Statements, None, &[(Lock, 1.0)]), TileStatus::Info);
}

/// Counters that cover every database since the server started don't show what this one waits for.
#[test]
fn counters_shared_by_the_server_never_need_a_look() {
    let waits = waited(WaitScope::SinceStartup, Some(1e9), &[(WaitClass::Lock, 1.0)]);
    let up = || scan().pressure(|pressure| pressure.uptime_hours = Some(24.0));
    let shared = tile_of(up(), COUNTERS, Some(&waits));
    assert_eq!(shared.status, TileStatus::Info);
    assert_eq!(shared.detail.as_deref(), Some("the server's counters."));
    let own = tile_of(up(), WaitCounters { database_only: |_| true }, Some(&waits));
    assert_eq!(own.status, TileStatus::Watch);
}

/// A slow query log only knows how long its statements waited for locks.
#[test]
fn a_slow_log_shows_its_lock_time() {
    let waits = waited(WaitScope::Statements, Some(500.0), &[(WaitClass::Lock, 1.0)]);
    let logged = |waits: &WaitsReport, policy| {
        tile_of(
            scan().workload(|workload: &mut Workload| workload.kind = Some(WorkloadKind::SlowLog)),
            policy,
            Some(waits),
        )
    };
    let said = |tile: Tile| tile.takeaway.contains("500 ms of locks");
    assert!(said(logged(&waits, INSTRUMENTS)));
    assert!(!said(logged(&waits, COUNTERS)));
    assert!(!said(tile_of(scan(), INSTRUMENTS, Some(&waits))), "these statements weren't read from a log");
    let window = WaitsReport { scope: WaitScope::Window, ..waits };
    assert!(!said(logged(&window, INSTRUMENTS)));
}

#[test]
fn without_waits_the_tile_says_why_and_what_else_to_do() {
    const NO_SESSIONS: CapabilityProfile = {
        let plain = capabilities(false);
        CapabilityProfile { abilities: EngineAbilities { sessions: false, ..plain.abilities }, ..plain }
    };
    static OPENS_FILES: Profile = Profile { capabilities: &NO_SESSIONS, ..PROFILE };
    let missing = |capability, reason: &str| MissingCapability {
        capability,
        reason: culprit_model::LocalizedText::engine(reason),
        fix: None,
        action: None,
    };
    let refused = |policy| {
        let scan = scan().with(|fields| {
            fields.server.missing =
                vec![missing(Capability::QueryPlans, "no plans"), missing(Capability::WaitStats, "no right")];
        });
        tile_of(scan, policy, None)
    };
    for policy in [COUNTERS, INSTRUMENTS] {
        let tile = refused(policy);
        assert_eq!(tile.status, TileStatus::Unavailable);
        assert!(tile.takeaway.contains("no right"), "{}", tile.takeaway);
        assert_eq!(tile.detail, Some(t!("view.dashboard.waits.sample_instead")));
    }
    let without = |profile| tile_of(ScanFixture::of(profile), COUNTERS, None).detail;
    assert_eq!((without(&PROFILE).is_some(), without(&OPENS_FILES)), (true, None));
    let unread = Unavailable { explanation: "view.dashboard.waits.none", source: Some("waits") };
    let tile = tile_of(scan().source("waits", SourceState::Unavailable), unread, None);
    assert_eq!(tile.takeaway, t!("view.dashboard.waits.none"));
    assert_ne!(tile.detail, Some(t!("view.dashboard.waits.sample_instead")), "the failed read explains itself");
}

#[test]
fn waiting_is_a_real_amount_from_a_minute_a_day_or_a_second_right_now() {
    let of_window = |hours, ms| material(hours, Some(240.0), WaitScope::Window, ms);
    assert!(of_window(Some(48.0), 120_000.0) && !of_window(Some(48.0), 119_999.0));
    assert!(of_window(Some(1.0), 2_500.0) && !of_window(Some(0.9), 1_000_000.0) && !of_window(None, 1_000_000.0));
    assert!(material(None, Some(48.0), WaitScope::SinceStartup, 120_000.0));
    assert!(material(None, None, WaitScope::Sampled, 1_000.0));
    assert!(!material(None, None, WaitScope::Sampled, 999.0));
}
