//! One dashboard projection for CLI and agent readers.
use super::mask::{
    IdentityMasker, is_timestamp, is_timestamp_scan_id, mask_finding_id_for_redaction, mask_finding_id_str,
};
use culprit_core::Report;
use culprit_model::reports::dashboard::{Dashboard, ItemKind, Tile, TileKey, TileMetric, TileStatus};
use culprit_model::{Engine, error::Result, t};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use std::collections::BTreeMap;

/// Only typed measurements can explain a tile publicly. A status is still useful when
/// there are no measurements, for instance when the live read was unavailable.
fn summarize_tile(tile: &mut Tile) {
    tile.title = tile.key.label();
    tile.detail = None;
    tile.next = None;
    tile.metrics = tile.metrics.iter().filter_map(TileMetric::public_measurement).collect();
    tile.takeaway = if tile.metrics.is_empty() {
        match tile.status {
            TileStatus::Good => t!("ui.dashboard.status.good"),
            TileStatus::Info => t!("ui.dashboard.status.info"),
            TileStatus::Unavailable => t!("ui.dashboard.status.unavailable"),
            TileStatus::Watch => t!("ui.dashboard.status.watch"),
            TileStatus::Bad => t!("ui.dashboard.status.bad"),
        }
    } else {
        tile.metrics.iter().map(|m| format!("{} {}", m.label, m.text)).collect::<Vec<_>>().join(" · ")
    };
}

/// Signal rows can be keyed by a measurement, a file reference, a replica, or a row number.
/// Only product-defined keys and structural row references are safe to publish as-is.
fn project_signal(key: TileKey, id: &mut String, masker: &IdentityMasker<'_>) {
    let kind = match key {
        TileKey::Replication => SensitiveKind::Replica,
        TileKey::Health | TileKey::Connections if culprit_model::resources::signal_id::is_declared(id) => return,
        TileKey::Storage
            if culprit_model::valid_digest(id)
                || id.strip_prefix("file-row-").is_some_and(|ordinal| ordinal.parse::<usize>().is_ok()) =>
        {
            return;
        }
        TileKey::Failures if id.parse::<usize>().is_ok() => return,
        _ => SensitiveKind::MetricName,
    };
    *id = masker.mask(kind, id);
}

/// Only verified report provenance or a successful live refresh can bind
/// displayed identities to the saved connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteKeyScope {
    Detached,
    LiveTile,
    ReportAndLive,
}

/// Keep the report's own issued links through a live refresh. A file without
/// saved-owner provenance must retain its detached aliases even in a saved directory.
pub struct DashboardIdentities {
    finding_ids: BTreeMap<String, String>,
    route: RouteKeyScope,
    /// The report also holds a plan of another engine, which no grant for this one covers.
    pub(crate) holds_another_engine: bool,
}

impl DashboardIdentities {
    pub fn from_report(report: &Report) -> Self {
        let masker = IdentityMasker::for_report(report);
        let finding_ids = report
            .findings
            .iter()
            .map(|finding| (finding.id.to_string(), mask_finding_id_for_redaction(finding, &masker)))
            .collect();
        let route = if report.snapshot.redaction_stamps.is_some() {
            RouteKeyScope::ReportAndLive
        } else {
            RouteKeyScope::Detached
        };
        Self { finding_ids, route, holds_another_engine: super::disclosure::holds_another_engine(report) }
    }

    pub(crate) fn include_live_tile(&mut self) {
        if self.route == RouteKeyScope::Detached {
            self.route = RouteKeyScope::LiveTile;
        }
    }

    pub(crate) fn publication_masker(
        &self,
        acquire: impl FnOnce() -> Result<IdentityMasker<'static>>,
    ) -> Result<IdentityMasker<'static>> {
        match self.route {
            RouteKeyScope::Detached => Ok(IdentityMasker::unstamped()),
            RouteKeyScope::LiveTile | RouteKeyScope::ReportAndLive => {
                let masker = acquire()?;
                if !masker.is_keyed() {
                    return Err(crate::redaction_ingress::RedactionKeyUnavailable.into());
                }
                Ok(masker)
            }
        }
    }
}

pub fn project(
    dashboard: &mut Dashboard,
    engine: Engine,
    policy: SqlDisclosure,
    route_masker: &IdentityMasker<'_>,
    identities: &DashboardIdentities,
) -> Result<()> {
    if policy.allows_original() {
        return Ok(());
    }
    let detached = IdentityMasker::unstamped();
    let report_masker = if identities.route == RouteKeyScope::ReportAndLive { route_masker } else { &detached };
    let known_ref = Some(&identities.finding_ids);
    dashboard.product = super::disclosure::sanitize_product_label(&dashboard.product, engine);
    dashboard.database = report_masker.mask_if(policy, SensitiveKind::DatabaseName, &dashboard.database);
    if !is_timestamp(&dashboard.taken_at) {
        dashboard.taken_at = policy.opaque(&dashboard.taken_at).to_owned();
    }
    if !is_timestamp_scan_id(&dashboard.report_id) {
        dashboard.report_id = report_masker.mask(SensitiveKind::ScanId, &dashboard.report_id);
    }
    dashboard.coverage = dashboard.coverage.as_deref().map(|value| policy.opaque(value).into());
    for tile in &mut dashboard.tiles {
        let masker = if tile.key == TileKey::Now && identities.route == RouteKeyScope::LiveTile {
            route_masker
        } else {
            report_masker
        };
        summarize_tile(tile);
        // The statistics tile copies SQL from a finding or a capability action. Neither carries grammar proof.
        tile.fix_sql = if tile.key == TileKey::Statistics {
            None
        } else {
            tile.fix_sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?
        };
        for item in &mut tile.items {
            item.label = policy.opaque(&item.label).into();
            item.value = None;
            item.at = item.at.take().filter(|at| is_timestamp(at));
            if let Some(finding_id) = &mut item.finding_id {
                *finding_id = mask_finding_id_str(finding_id, policy, masker, known_ref);
            }
            match item.kind {
                ItemKind::Finding => {
                    item.id = mask_finding_id_str(&item.id, policy, masker, known_ref);
                }
                ItemKind::Session => {
                    item.id = masker.mask(SensitiveKind::SessionId, &item.id);
                }
                ItemKind::IndexAdd | ItemKind::IndexCleanup | ItemKind::Deadlock => {
                    item.id = masker.mask(SensitiveKind::NativeIdentity, &item.id);
                }
                ItemKind::Signal => project_signal(tile.key, &mut item.id, masker),
                ItemKind::Query | ItemKind::Wait | ItemKind::Rule | ItemKind::PlanChange | ItemKind::Capability => {}
            }
        }
    }
    culprit_checks::views::dashboard::summarize(dashboard);
    if let Some(tile) = dashboard.attention.first().and_then(|key| dashboard.tile(*key)) {
        dashboard.headline = format!("{} · {}", tile.title, tile.takeaway);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use culprit_model::reports::dashboard::TileItem;
    use culprit_model::t;

    use super::*;
    use crate::fixture_admission::{admit_report, analyze_fixture, fixture_engine};

    #[test]
    fn signal_rows_distinguish_public_metrics_from_private_replica_names_and_plugin_keys() {
        use culprit_model::resources::signal_id::CONNECTIONS;
        let ingress =
            crate::redaction_ingress::RedactionIngress::from_test_secret(&culprit_model::Secret::from("75".repeat(32)))
                .unwrap();
        let masker = IdentityMasker::keyed(ingress);
        let id = |tile, value: &str| {
            let mut id = value.to_owned();
            project_signal(tile, &mut id, &masker);
            id
        };
        assert_eq!(id(TileKey::Health, CONNECTIONS), CONNECTIONS);
        assert_eq!(id(TileKey::Connections, CONNECTIONS), CONNECTIONS);
        assert_eq!(id(TileKey::Replication, CONNECTIONS), masker.mask(SensitiveKind::Replica, CONNECTIONS));
        let unknown = "private_provider_key";
        for key in [TileKey::Connections, TileKey::Health, TileKey::Storage, TileKey::Failures] {
            assert_eq!(id(key, unknown), masker.mask(SensitiveKind::MetricName, unknown));
        }
        assert_eq!(id(TileKey::Storage, "file-row-1"), "file-row-1");
        assert_eq!(id(TileKey::Storage, &"1".repeat(64)), "1".repeat(64));
        assert_eq!(id(TileKey::Failures, "1"), "1");
    }

    #[test]
    fn a_live_tile_uses_the_route_key_without_reissuing_a_detached_reports_links() {
        let mut report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        report.snapshot.redaction_stamps = None;
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let mut identities = DashboardIdentities::from_report(&report);
        identities.include_live_tile();
        let (original, issued) = identities.finding_ids.iter().find(|(raw, public)| raw != public).unwrap();
        let mut session = TileItem::new(ItemKind::Session, "private-session", "");
        session.finding_id = Some(original.clone());
        let mut live = dashboard.tiles[0].clone();
        live.key = TileKey::Now;
        live.items = vec![session];
        dashboard.tiles.retain(|tile| tile.key != TileKey::Now);
        dashboard.tiles.push(live);

        let ingress =
            crate::redaction_ingress::RedactionIngress::from_test_secret(&culprit_model::Secret::from("75".repeat(32)))
                .unwrap();
        let key = identities.publication_masker(|| Ok(IdentityMasker::keyed(ingress))).unwrap();
        project(&mut dashboard, owner, SqlDisclosure::redacted(owner), &key, &identities).unwrap();
        let item = &dashboard.tile(TileKey::Now).unwrap().items[0];
        assert_eq!(item.id, key.mask(SensitiveKind::SessionId, "private-session"));
        assert_eq!(item.finding_id.as_ref(), Some(issued));
        assert_eq!(dashboard.database, culprit_model::REDACTED_PLACEHOLDER);
    }

    #[test]
    fn public_dashboard_accepts_only_valid_capture_and_event_clocks() {
        let report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let policy = SqlDisclosure::redacted(owner);
        let masker = IdentityMasker::unstamped();
        let captured = dashboard.taken_at.clone();
        let cases = [
            (TileKey::Deadlocks, ItemKind::Deadlock, "private_event_time", "2026-10-11 12:13:46.123"),
            (TileKey::DbTime, ItemKind::PlanChange, "2026-02-31T12:13:46Z", "2026-10-11T12:13:46.235+02:00"),
        ];
        for (key, kind, rejected, valid) in cases {
            let tile = dashboard.tiles.iter_mut().find(|tile| tile.key == key).unwrap();
            tile.items = [rejected, valid]
                .into_iter()
                .map(|at| {
                    let mut item = TileItem::new(kind, "1234", "");
                    item.at = Some(at.into());
                    item
                })
                .collect();
        }

        project(&mut dashboard, owner, policy, &masker, &DashboardIdentities::from_report(&report)).unwrap();
        assert_eq!(dashboard.taken_at, captured);
        for (key, _, _, valid) in cases {
            let events = &dashboard.tile(key).unwrap().items;
            assert_eq!(events[0].at, None);
            assert_eq!(events[1].at.as_deref(), Some(valid));
        }
        assert!(!serde_json::to_string(&dashboard).unwrap().contains("private_event_time"));
    }

    #[test]
    fn only_a_producer_can_authorize_public_labels_and_numeric_formatting() {
        let report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let marker = "PRIVATE_dashboard_subject";
        dashboard.taken_at = marker.into();
        dashboard.coverage = Some(marker.into());
        dashboard.headline = marker.into();
        let tile = dashboard.tiles.iter_mut().find(|tile| tile.key == TileKey::Findings).unwrap();
        tile.title = marker.into();
        tile.takeaway = marker.into();
        tile.detail = Some(marker.into());
        tile.next = Some(marker.into());
        let item = tile.items.first_mut().unwrap();
        item.at = Some(marker.into());
        item.label = marker.into();
        item.value = Some(marker.into());
        let original = tile.metric("high").unwrap().clone();
        let high = tile.metrics.iter_mut().find(|m| m.key == "high").unwrap();
        high.key = marker.into();
        high.label = marker.into();
        high.text = marker.into();
        let mut wire = serde_json::to_value(&original).unwrap();
        assert!(wire.get("definition").is_none());
        wire["label"] = marker.into();
        wire["text"] = marker.into();
        wire["definition"] = serde_json::json!({"key": "high", "label": marker, "format": "Integer"});
        let decoded: TileMetric = serde_json::from_value(wire).unwrap();
        assert!(decoded.public_measurement().is_none());
        tile.metrics.push(decoded);
        tile.metrics.push(TileMetric::new("high", marker, Some(99.0), marker));

        let masker = IdentityMasker::unstamped();
        let mut granted = dashboard.clone();
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_model::EngineId) -> bool {
                owner == &culprit_portable_roster::engine_ids::POSTGRES
            }
        }
        let identities = DashboardIdentities::from_report(&report);
        project(&mut granted, owner, SqlDisclosure::at_publication(owner, &Grant), &masker, &identities).unwrap();
        assert_eq!(granted, dashboard);

        project(&mut dashboard, owner, SqlDisclosure::redacted(owner), &masker, &identities).unwrap();
        let tile = dashboard.tile(TileKey::Findings).unwrap();
        assert_eq!(tile.title, TileKey::Findings.label());
        assert_eq!(tile.metrics.iter().filter(|m| m.key == "high").count(), 1);
        assert_eq!(tile.metric("high").unwrap(), &original);
        assert_eq!(original.label, t!("view.dashboard.findings.metric.high"));
        assert_eq!(original.text, original.value.unwrap().to_string());
        assert!(tile.takeaway.contains(&format!("{} {}", original.label, original.text)));
        assert_eq!(dashboard.taken_at, "…");
        assert_eq!(tile.items[0].at, None);
        assert_eq!(dashboard.coverage.as_deref(), Some("…"));
        assert!(!dashboard.headline.is_empty() && dashboard.headline != "…");
        assert!(!serde_json::to_string(&dashboard).unwrap().contains(marker));
    }
}
