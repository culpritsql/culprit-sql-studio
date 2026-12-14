//! Portable health dashboard tile.

use culprit_model::{
    catalog_key,
    finding::DashboardSignalSlot,
    format,
    resources::{Signal, SignalStatus, signal_id},
    t,
};

use super::evidence::{DashboardFindings, DashboardReadings};
use super::{severity_status, signal_status, signal_value};
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

/// Engine-specific observations may supply either tile or an additional failures or statistics reading.
pub struct OperationalTiles {
    pub health: Tile,
    pub replication: Tile,
    pub failures: Option<Tile>,
    pub connection_source: Option<&'static str>,
    pub statistics_warning: Option<culprit_model::i18n::Message>,
}

impl OperationalTiles {
    pub fn new(health: Tile, replication: Tile) -> Self {
        Self { health, replication, failures: None, connection_source: None, statistics_warning: None }
    }
}

impl DashboardReadings<'_> {
    pub fn replica_lag(
        &self,
        findings: &DashboardFindings<'_>,
        pressure_source: Option<&str>,
        empty_status: TileStatus,
        empty_message: &str,
    ) -> OperationalTiles {
        let health = self.health(findings, pressure_source);
        let replication = super::signal_tiles::replication(self, findings, empty_status, empty_message);
        OperationalTiles::new(health, replication)
    }

    fn health(&self, findings: &DashboardFindings<'_>, pressure_source: Option<&str>) -> Tile {
        let profile = self.access.profile();
        let Some(pressure) = self.pressure else {
            if self.has_operational_health {
                return attach_operational(
                    findings,
                    Tile::new(TileKey::Health, TileStatus::Info, t!("view.dashboard.health.operational")),
                );
            }
            let engine = profile.label().to_string();
            let headline = if profile.abilities().sessions {
                t!("view.dashboard.health.none")
            } else {
                t!("view.dashboard.health.serverless", engine = &engine)
            };
            let mut tile = Tile::new(TileKey::Health, TileStatus::Unavailable, headline);
            tile.detail = Some(match pressure_source.and_then(|name| self.collector_note(&[name])) {
                Some(note) => note,
                None if !profile.abilities().sessions => {
                    t!("view.dashboard.health.serverless_detail", engine = &engine)
                }
                None => t!("view.dashboard.health.scan_again"),
            });
            return tile;
        };
        let mut signals: Vec<&Signal> = pressure.signals.iter().collect();
        // Worst first, then healthy, then ungraded: an ungraded counter must never push a healthy signal out.
        signals.sort_by_key(|s| match s.status {
            SignalStatus::Bad => 0,
            SignalStatus::Watch => 1,
            SignalStatus::Good => 2,
            SignalStatus::Info => 3,
        });
        let graded = signals.iter().filter(|s| s.status != SignalStatus::Info).count();
        let bad = signals.iter().filter(|s| s.status == SignalStatus::Bad).count();
        let watch = signals.iter().filter(|s| s.status == SignalStatus::Watch).count();
        let mut status = if bad > 0 {
            TileStatus::Bad
        } else if watch > 0 {
            TileStatus::Watch
        } else if graded > 0 {
            TileStatus::Good
        } else {
            TileStatus::Info
        };
        let mut takeaway = match signals.first().filter(|s| matches!(s.status, SignalStatus::Bad | SignalStatus::Watch))
        {
            Some(worst) => match &worst.healthy {
                Some(healthy) => t!(
                    "view.dashboard.health.worst_healthy",
                    signal = &worst.label,
                    value = signal_value(worst),
                    healthy = healthy.trim_end_matches('.')
                ),
                None => t!("view.dashboard.health.worst", signal = &worst.label, value = signal_value(worst)),
            },
            None if graded == 1 => t!("view.dashboard.health.one_healthy"),
            None if graded > 0 => t!("view.dashboard.health.all_healthy", count = graded.to_string()),
            None => t!("view.dashboard.health.ungraded", n = signals.len(), count = signals.len().to_string()),
        };
        let mut items: Vec<TileItem> = Vec::new();
        // An old open transaction holds back cleanup on every engine; it earns a row of its own.
        if let Some(tx) = pressure.oldest_transaction.as_ref() {
            let held_cleanup_finding = findings.slot(DashboardSignalSlot::HeldCleanup).iter().find(|f| f.actionable);
            let tx_status = held_cleanup_finding.map(|f| severity_status(f.severity)).unwrap_or(TileStatus::Info);
            let mut item = TileItem::new(
                ItemKind::Signal,
                signal_id::OLDEST_TRANSACTION,
                t!("view.dashboard.health.oldest_transaction"),
            );
            let open = format::duration(tx.seconds * 1000.0);
            item.value = Some(match tx.state_words().as_deref() {
                Some(state) => t!("view.dashboard.health.oldest_transaction_state", duration = open, state = state),
                None => open,
            });
            item.status = Some(tx_status);
            if let Some(assessed) = held_cleanup_finding
                && tx_status >= TileStatus::Watch
                && status < tx_status
            {
                status = tx_status;
                takeaway = format!("{}.", assessed.title.trim_end_matches('.'));
            }
            items.push(item);
        }
        items.extend(signals.iter().take(8).map(|s| {
            let mut item = TileItem::new(ItemKind::Signal, s.key.clone(), s.label.clone());
            item.value = Some(signal_value(s));
            item.status = Some(signal_status(s.status));
            item
        }));
        let mut tile = Tile::new(TileKey::Health, status, takeaway);
        let more = (bad + watch).saturating_sub(1);
        tile.detail = if more > 0 {
            Some(t!("view.dashboard.health.more", n = more, count = more.to_string()))
        } else {
            Some(t!("view.dashboard.health.periods"))
        };
        let healthy = graded - bad - watch;
        tile.metrics = vec![
            TileMetric::measured(
                "bad",
                catalog_key!("view.dashboard.health.metric.bad"),
                Some(bad as f64),
                MetricFormat::Integer,
            ),
            TileMetric::measured(
                "watch",
                catalog_key!("view.dashboard.health.metric.watch"),
                Some(watch as f64),
                MetricFormat::Integer,
            ),
            TileMetric::measured(
                "healthy",
                catalog_key!("view.dashboard.health.metric.healthy"),
                Some(healthy as f64),
                MetricFormat::Integer,
            ),
        ];
        tile.items = items;
        attach_operational(findings, tile)
    }
}

pub fn attach_operational(findings: &DashboardFindings<'_>, mut tile: Tile) -> Tile {
    let findings = findings.slot(DashboardSignalSlot::OperationalHealth);
    for f in findings.iter().take(3) {
        let status = if f.actionable { severity_status(f.severity) } else { TileStatus::Info };
        if status >= TileStatus::Watch && status > tile.status {
            tile.status = status;
            tile.takeaway = f.title.to_string();
        }
        let mut item = TileItem::new(ItemKind::Finding, f.id, f.title);
        item.finding_id = Some(f.id.to_string());
        item.status = Some(status);
        tile.items.push(item);
    }
    tile
}
