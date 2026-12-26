//! Portable health dashboard tile.

use culprit_check_kit::{own_dashboard::OwnTiles, own_policies::DashboardPolicy};
use culprit_model::{
    catalog_key,
    finding::DashboardSignalSlot,
    format,
    resources::{Signal, SignalStatus, signal_id},
    t,
};

use super::evidence::{DashboardFindings, DashboardReadings};
use super::{severity_status, signal_value};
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

    /// Put the tiles that an engine fills from its own facts in the place of the shared ones.
    pub fn with_own(self, findings: &DashboardFindings<'_>, own: OwnTiles) -> Self {
        Self {
            health: own.health.map_or(self.health, |health| attach_operational(findings, health)),
            replication: own.replication.unwrap_or(self.replication),
            failures: own.failures.or(self.failures),
            ..self
        }
    }
}

/// What looks healthy can end with a period of its own.
fn one_period(mut words: String) -> String {
    if words.ends_with("..") {
        words.pop();
    }
    words
}

impl DashboardReadings<'_> {
    /// The tiles that every scan can fill, in the way that its engine declares.
    pub fn tiles(&self, findings: &DashboardFindings<'_>, own: &DashboardPolicy) -> OperationalTiles {
        OperationalTiles {
            connection_source: own.connection_source,
            statistics_warning: own.statistics_warning.and_then(|warning| warning(self.settings)),
            ..OperationalTiles::new(
                self.health(findings, own.pressure_source),
                super::signal_tiles::replication(self, findings, &own.no_replication),
            )
        }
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
            Some(worst) => {
                let (signal, value) = (worst.recorded_label(), signal_value(worst));
                match &worst.healthy {
                    Some(healthy) => one_period(t!(
                        "view.dashboard.health.worst_healthy",
                        signal = signal,
                        value = value,
                        healthy = healthy
                    )),
                    None => t!("view.dashboard.health.worst", signal = signal, value = value),
                }
            }
            None if graded == 1 => t!("view.dashboard.health.one_healthy"),
            None if graded > 0 => t!("view.dashboard.health.all_healthy", count = format::digits(graded.to_string())),
            None => t!(
                "view.dashboard.health.ungraded",
                n = signals.len(),
                count = format::digits(signals.len().to_string())
            ),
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
                takeaway = assessed.sentence();
            }
            items.push(item);
        }
        let (rows, scope) = super::signal_tiles::signal_rows(signals.iter().take(8).copied());
        items.extend(rows);
        let mut tile = Tile::new(TileKey::Health, status, takeaway);
        tile.scope = scope;
        let more = (bad + watch).saturating_sub(1);
        tile.detail =
            (more > 0).then(|| t!("view.dashboard.health.more", n = more, count = format::digits(more.to_string())));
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

fn attach_operational(findings: &DashboardFindings<'_>, mut tile: Tile) -> Tile {
    let findings = findings.slot(DashboardSignalSlot::OperationalHealth);
    for f in findings.iter().take(3) {
        let status = if f.actionable { severity_status(f.severity) } else { TileStatus::Info };
        if status >= TileStatus::Watch && status > tile.status {
            tile.status = status;
            tile.takeaway = f.title.to_string();
        }
        let mut item = TileItem::new(ItemKind::Finding, f.id, f.title.to_string());
        item.finding_id = Some(f.id.to_string());
        item.status = Some(status);
        tile.items.push(item);
    }
    tile
}

#[cfg(test)]
mod tests;
