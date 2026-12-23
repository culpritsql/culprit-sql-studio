//! Which tile leads the dashboard. The helpers show the tiles one scan and its findings.
use super::*;
use crate::{
    refine::test_support::{finding, subject},
    views::dashboard::evidence::{DashboardFindings, DashboardReadings},
};
use culprit_check_kit::{
    test_support::{FixtureScan, ScanFixture},
    wait_policy::WaitPolicy,
};
use culprit_model::{
    EngineAccess, Environment,
    finding::{Category, DashboardSignalSlot, Finding, SubjectKind},
};

/// One scan and the findings the tiles are shown with.
pub(super) struct Report {
    pub(super) scan: FixtureScan,
    pub(super) findings: Vec<Finding>,
}

impl Report {
    pub(super) fn readings(&self) -> DashboardReadings<'_> {
        let fields = self.scan.base().fields();
        DashboardReadings {
            access: EngineAccess::admitted(self.scan.engine()),
            wait_policy: WaitPolicy::UNAVAILABLE.dashboard,
            server: &fields.server,
            taken_at: fields.taken_at.as_str(),
            pressure: fields.pressure.as_ref(),
            has_operational_health: false,
            settings: &fields.settings,
            sources: &fields.sources,
            notes: &fields.notes,
        }
    }

    pub(super) fn evidence(&self) -> DashboardFindings<'_> {
        DashboardFindings::from_findings(&self.findings)
    }
}

pub(super) fn flagged(slot: DashboardSignalSlot, title: &str, severity: Severity) -> Finding {
    let mut finding = finding("a-check", title, Category::Configuration, subject(SubjectKind::Database, "shop"));
    finding.facts.signal_slot = Some(slot);
    (finding.title, finding.severity) = (title.into(), severity);
    finding
}

/// The tiles that need a look, in order, and the sentence that leads the dashboard.
fn led(tiles: &[(TileKey, TileStatus)]) -> (Vec<TileKey>, String) {
    let mut dashboard = Dashboard {
        connection: "orders".into(),
        engine: culprit_check_kit::test_support::profile::ID,
        product: "Engine 1".into(),
        database: "orders".into(),
        environment: Environment::Production,
        report_id: "one".into(),
        taken_at: ScanFixture::TAKEN_AT.into(),
        coverage: None,
        headline: String::new(),
        attention: Vec::new(),
        tiles: tiles.iter().map(|&(key, status)| Tile::new(key, status, format!("{key:?}"))).collect(),
    };
    summarize(&mut dashboard);
    (dashboard.attention, dashboard.headline)
}

/// Without statistics about statements, turning them on comes before everything but what happens right now.
#[test]
fn the_most_urgent_tile_leads() {
    use TileKey::{DbTime, Findings, Now, Statistics, Waits};
    use TileStatus::{Bad, Good, Info, Unavailable, Watch};
    let attention = |tiles: &[(TileKey, TileStatus)]| led(tiles).0;
    let watched = [(Findings, Watch), (Statistics, Watch), (Now, Watch)];
    let beside = |other| [&watched[..], &[other]].concat();
    assert_eq!(attention(&beside((DbTime, Info))), [Now, Findings, Statistics]);
    assert_eq!(attention(&beside((DbTime, Unavailable))), [Now, Statistics, Findings]);
    assert_eq!(attention(&beside((Waits, Unavailable))), [Now, Findings, Statistics]);
    assert_eq!(attention(&[(Now, Watch), (Waits, Bad)]), [Waits, Now], "the worse one leads");
    assert_eq!(led(&[(Now, Good), (Waits, Bad)]).1, "Waits");
    assert_eq!(led(&[(Now, Good)]).1, "Nothing needs a look right now.");
    assert!(led(&[(Now, Good), (Waits, Unavailable)]).1.ends_with("one tile has no data here."));
}
