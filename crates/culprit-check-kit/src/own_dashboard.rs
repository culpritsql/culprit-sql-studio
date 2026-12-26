//! The dashboard tiles that an engine fills from its own facts.

use crate::own_checks::{OwnChecks, OwnFacts};
use culprit_model::{LocalizedText, Severity, SourceOutcome, finding::DashboardSignalSlot, reports::dashboard::Tile};

/// What a scan and its findings lend for the tiles.
pub struct DashboardFacts<'a, Own: OwnChecks> {
    pub facts: OwnFacts<'a, Own>,
    pub sources: &'a [SourceOutcome],
    /// Whether the scan has signals of a kind that the shared health tile shows.
    pub has_signals: bool,
    /// What a sentence calls the product.
    pub product: &'static str,
    /// The worst finding for this part of the dashboard.
    pub headline: &'a dyn Fn(DashboardSignalSlot) -> Option<(Severity, LocalizedText)>,
}

/// Each tile replaces the one that every scan can fill. `None` keeps that one. The findings about the server's health are
/// added to the health tile, whoever fills it.
#[derive(Default)]
pub struct OwnTiles {
    pub health: Option<Tile>,
    pub replication: Option<Tile>,
    pub failures: Option<Tile>,
}

pub trait OwnDashboard: OwnChecks {
    fn tiles(dashboard: &DashboardFacts<'_, Self>) -> OwnTiles;
}
