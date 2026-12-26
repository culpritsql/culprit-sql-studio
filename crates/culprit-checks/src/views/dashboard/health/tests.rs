//! How the health tile grades a server's counters, its oldest transaction and the findings about its operation.
use super::*;
use crate::views::dashboard::tests::{Report, flagged};
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    Severity, SignalScope,
    finding::{Actionability, Finding},
    message,
    resources::{OpenTransaction, SignalUnit},
};

fn signal(name: &str, status: SignalStatus) -> Signal {
    let mut signal = Signal::new(
        name,
        message!("health.label.whole_server", label = name),
        7.0,
        SignalUnit::Count,
        SignalScope::Now,
    );
    signal.status = status;
    signal
}

fn report(statuses: &[SignalStatus], transaction: bool, findings: Vec<Finding>) -> Report {
    let scan = ScanFixture::healthy().pressure(|pressure| {
        pressure.signals = statuses.iter().enumerate().map(|(at, &status)| signal(&format!("s{at}"), status)).collect();
        pressure.oldest_transaction = transaction.then(|| OpenTransaction { seconds: 60.0, ..Default::default() });
    });
    Report { scan: scan.admit(), findings }
}

fn health(report: &Report) -> Tile {
    report.readings().health(&report.evidence(), None)
}

#[test]
fn the_worst_counter_grades_the_tile() {
    use SignalStatus::{Bad, Good, Info, Watch};
    let tile = |statuses: &[SignalStatus]| {
        let tile = health(&report(statuses, false, Vec::new()));
        let metrics: Vec<_> = tile.metrics.iter().map(|metric| metric.value.unwrap()).collect();
        (tile.status, metrics, tile.takeaway, tile.detail)
    };
    let (status, metrics, takeaway, detail) = tile(&[Info, Good, Good, Watch, Bad]);
    assert_eq!((status, metrics), (TileStatus::Bad, vec![1.0, 1.0, 2.0]));
    assert!(takeaway.contains("s4"), "{takeaway}");
    assert_eq!(detail.as_deref(), Some("1 more signal also needs a look."));

    let (status, _, takeaway, detail) = tile(&[Good, Watch]);
    assert_eq!((status, detail), (TileStatus::Watch, None));
    assert!(takeaway.contains("s1"), "{takeaway}");
    let quiet = |statuses| {
        let (status, _, takeaway, _) = tile(statuses);
        (status, takeaway)
    };
    assert_eq!(quiet(&[Good, Info]), (TileStatus::Good, "The one graded signal looks healthy.".into()));
    assert_eq!(quiet(&[Good, Good]), (TileStatus::Good, "All 2 graded signals look healthy.".into()));
    assert_eq!(quiet(&[Info, Info]), (TileStatus::Info, "2 measurements, none graded.".into()));
}

/// A finding about the transaction leads the tile only when it is worse than the counters.
#[test]
fn an_old_transaction_leads_when_its_finding_is_worse() {
    let tile = |counters, severity: Option<Severity>| {
        let held = severity.map(|severity| flagged(DashboardSignalSlot::HeldCleanup, "Held for a day", severity));
        let tile = health(&report(&[counters], true, held.into_iter().collect()));
        let row = tile.items[0].status.unwrap();
        (tile.status, tile.takeaway == "Held for a day.", row)
    };
    use SignalStatus::{Good, Info, Watch};
    assert_eq!(tile(Good, Some(Severity::Medium)), (TileStatus::Watch, true, TileStatus::Watch));
    assert_eq!(tile(Watch, Some(Severity::Medium)), (TileStatus::Watch, false, TileStatus::Watch));
    assert_eq!(tile(Watch, Some(Severity::High)), (TileStatus::Bad, true, TileStatus::Bad));
    assert_eq!(tile(Good, Some(Severity::Low)), (TileStatus::Good, false, TileStatus::Info));
    assert_eq!(tile(Info, None), (TileStatus::Info, false, TileStatus::Info));
}

#[test]
fn a_finding_about_the_server_leads_when_it_is_worse() {
    let tile = |status, severity, actionability| {
        let mut finding = flagged(DashboardSignalSlot::OperationalHealth, "Backups are late", severity);
        finding.actionability = actionability;
        let report = report(&[], false, vec![finding]);
        let tile = attach_operational(&report.evidence(), Tile::new(TileKey::Health, status, "Before"));
        assert_eq!(tile.items.len(), 1);
        (tile.status, tile.takeaway)
    };
    let needs = Actionability::NeedsAttention;
    let led = |status| (status, "Backups are late".to_owned());
    let kept = |status| (status, "Before".to_owned());
    assert_eq!(tile(TileStatus::Info, Severity::Medium, needs), led(TileStatus::Watch));
    assert_eq!(tile(TileStatus::Watch, Severity::Medium, needs), kept(TileStatus::Watch));
    assert_eq!(tile(TileStatus::Watch, Severity::High, needs), led(TileStatus::Bad));
    assert_eq!(tile(TileStatus::Good, Severity::Low, needs), kept(TileStatus::Good));
    assert_eq!(tile(TileStatus::Info, Severity::High, Actionability::Information), kept(TileStatus::Info));
}

/// A made-up shop shows its tills on the health tile and leaves its replicas to the shared one.
#[test]
fn an_engine_s_own_tile_takes_the_place_of_the_shared_one_and_keeps_the_findings_about_the_server() {
    let late = flagged(DashboardSignalSlot::OperationalHealth, "Backups are late", Severity::Medium);
    let report = report(&[SignalStatus::Good], false, vec![late]);
    let shared = || report.readings().tiles(&report.evidence(), &DashboardPolicy::UNREADABLE);
    let tills = Tile::new(TileKey::Health, TileStatus::Info, "Four tills are open");
    let returns = Tile::new(TileKey::Failures, TileStatus::Info, "Two returns");

    let own = OwnTiles { health: Some(tills), failures: Some(returns.clone()), ..OwnTiles::default() };
    let tiles = shared().with_own(&report.evidence(), own);
    assert!(tiles.health.metrics.is_empty(), "the shared counters are gone");
    assert_eq!((tiles.health.status, tiles.health.takeaway.as_str()), (TileStatus::Watch, "Backups are late"));
    assert_eq!(tiles.health.items.len(), 1);
    assert_eq!(tiles.failures, Some(returns));
    assert_eq!(tiles.replication, shared().replication);

    let without = shared().with_own(&report.evidence(), OwnTiles::default());
    assert_eq!((without.health, without.failures), (shared().health, None));
}

#[test]
fn a_scan_without_counters_says_so() {
    let without = Report { scan: ScanFixture::healthy().admit(), findings: Vec::new() };
    let mut readings = without.readings();
    readings.pressure = None;
    assert_eq!(readings.health(&without.evidence(), None).status, TileStatus::Unavailable);
    readings.has_operational_health = true;
    assert_eq!(readings.health(&without.evidence(), None).status, TileStatus::Info);
}
