//! One dashboard projection for CLI and agent readers.
use super::mask::{
    IdentityMasker, is_timestamp, is_timestamp_scan_id, mask_finding_id_for_redaction, mask_finding_id_str,
};
use culprit_core::Report;
use culprit_model::reports::dashboard::{Dashboard, ItemKind, Tile, TileKey, TileMetric, TileStatus};
use culprit_model::{GrammarProfile, SensitiveKind, disclosure::SqlDisclosure};
use culprit_model::{error::Result, t};
use std::collections::BTreeMap;

/// Write the tile again from its recipes, and say whether the takeaway is still its sentence. Without a recipe, the
/// measurements stand for it, or the status when there are none.
fn share_tile(tile: &mut Tile, grammar: &GrammarProfile) -> bool {
    let [title, takeaway, detail] = tile.shared_words(grammar);
    tile.title = title.unwrap_or_else(|| tile.key.label());
    tile.detail = detail;
    tile.next = None;
    tile.metrics = tile.metrics.iter().filter_map(TileMetric::public_measurement).collect();
    let is_sentence = takeaway.is_some();
    tile.takeaway = takeaway.unwrap_or_else(|| measured_takeaway(tile));
    is_sentence
}

fn measured_takeaway(tile: &Tile) -> String {
    if tile.metrics.is_empty() {
        match tile.status {
            TileStatus::Good => t!("ui.dashboard.status.good"),
            TileStatus::Info => t!("ui.dashboard.status.info"),
            TileStatus::Unavailable => t!("ui.dashboard.status.unavailable"),
            TileStatus::Watch => t!("ui.dashboard.status.watch"),
            TileStatus::Bad => t!("ui.dashboard.status.bad"),
        }
    } else {
        tile.metrics.iter().map(|m| format!("{} {}", m.label, m.text)).collect::<Vec<_>>().join(" · ")
    }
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
    dashboard.product = culprit_model::without_secrets(&dashboard.product).into_owned();
    dashboard.database = report_masker.mask_if(policy, SensitiveKind::DatabaseName, &dashboard.database);
    if !is_timestamp(&dashboard.taken_at) {
        dashboard.taken_at = policy.opaque(&dashboard.taken_at).to_owned();
    }
    if !is_timestamp_scan_id(&dashboard.report_id) {
        dashboard.report_id = report_masker.mask(SensitiveKind::ScanId, &dashboard.report_id);
    }
    if let Some(coverage) = &mut dashboard.coverage {
        *coverage = policy.report_text(coverage);
    }
    let grammar = policy.grammar();
    let mut measured = Vec::new();
    for tile in &mut dashboard.tiles {
        let masker = if tile.key == TileKey::Now && identities.route == RouteKeyScope::LiveTile {
            route_masker
        } else {
            report_masker
        };
        if !share_tile(tile, grammar) {
            measured.push(tile.key);
        }
        // The statistics tile copies SQL from a finding or a capability action. Neither carries grammar proof.
        tile.fix_sql = if tile.key == TileKey::Statistics {
            None
        } else {
            tile.fix_sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?
        };
        for item in &mut tile.items {
            let [label, value] = item.shared_words(grammar);
            item.label = label.unwrap_or_else(|| policy.opaque(&item.label).into());
            item.value = value;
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
    let first = dashboard.attention.first().filter(|key| measured.contains(key));
    if let Some(tile) = first.and_then(|key| dashboard.tile(*key)) {
        dashboard.headline = format!("{} · {}", tile.title, tile.takeaway);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use culprit_model::reports::dashboard::TileItem;
    use culprit_model::{i18n::ReportText, t};

    use super::*;
    use crate::fixture_admission::{admit_report, analyze_fixture, fixture_engine};

    #[test]
    fn a_live_tile_names_its_session_and_links_to_its_finding() {
        let mut report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        report.snapshot.redaction_stamps = None;
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let mut identities = DashboardIdentities::from_report(&report);
        identities.include_live_tile();
        let original = report.findings[0].id.to_string();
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
        project(&mut dashboard, SqlDisclosure::redacted(owner), &key, &identities).unwrap();
        let item = &dashboard.tile(TileKey::Now).unwrap().items[0];
        assert_eq!(item.id, "private-session");
        assert_eq!(item.finding_id.as_ref(), Some(&original));
        assert_eq!(dashboard.database, report.snapshot.server.database);
    }

    /// The name of a session statement is its own text. Without a statement, the engine's word for its state stands there.
    #[test]
    fn a_shared_live_tile_names_a_session_without_the_value_in_its_statement() {
        let report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let session = |id: &str, sql: Option<&str>| serde_json::json!({"id": id, "state": "active", "sql": sql, "elapsed_ms": 2_000.0});
        let live: culprit_core::LiveState = serde_json::from_value(serde_json::json!({
            "sessions": [
                session("71", Some("SET app.tenant_id = 4217")),
                session("72", Some("-- of 4217\nSET app.tenant_id = 4217")),
                session("73", None),
            ],
            "notes": ["seen 4217"], "idle_in_transaction": [], "waits": [], "blocking": null,
            "taken_at": "2026-01-01T00:00:00Z", "session_actions": [],
        }))
        .unwrap();
        culprit_core::analysis::dashboard::with_now(owner.spec(), &mut dashboard, &live);
        let whole = dashboard.tile(TileKey::Now).unwrap().clone();
        assert!(whole.items.iter().take(2).all(|item| item.label.contains("4217")), "{:?}", whole.items);

        let identities = DashboardIdentities::from_report(&report);
        project(&mut dashboard, SqlDisclosure::redacted(owner), &IdentityMasker::unstamped(), &identities).unwrap();
        let shared = dashboard.tile(TileKey::Now).unwrap();
        assert!(!serde_json::to_string(shared).unwrap().contains("4217"), "{shared:?}");
        assert_eq!(shared.takeaway, whole.takeaway);
        for (shared, whole) in shared.items.iter().zip(&whole.items) {
            assert!(shared.label.contains(&shared.id), "{}", shared.label);
            assert_eq!(shared.value, whole.value);
        }
        assert_eq!(shared.items[2].label, whole.items[2].label);
        assert!(whole.items[2].label.contains("active"), "{}", whole.items[2].label);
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

        project(&mut dashboard, policy, &masker, &DashboardIdentities::from_report(&report)).unwrap();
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
        dashboard.coverage = Some(ReportText::display_only(marker));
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
        project(&mut granted, SqlDisclosure::at_publication(owner, &Grant), &masker, &identities).unwrap();
        assert_eq!(granted, dashboard);

        project(&mut dashboard, SqlDisclosure::redacted(owner), &masker, &identities).unwrap();
        let tile = dashboard.tile(TileKey::Findings).unwrap();
        assert_eq!(tile.title, TileKey::Findings.label());
        assert_eq!(tile.metrics.iter().filter(|m| m.key == "high").count(), 1);
        assert_eq!(tile.metric("high").unwrap(), &original);
        assert_eq!(original.label, t!("view.dashboard.findings.metric.high"));
        assert_eq!(original.text, original.value.unwrap().to_string());
        assert!(tile.takeaway.contains(&format!("{} {}", original.label, original.text)));
        assert_eq!(dashboard.taken_at, "…");
        assert_eq!(tile.items[0].at, None);
        assert_eq!(dashboard.coverage.as_ref().map(ToString::to_string).as_deref(), Some("…"));
        assert!(!dashboard.headline.is_empty() && dashboard.headline != "…");
        assert!(!serde_json::to_string(&dashboard).unwrap().contains(marker));
    }
}
