//! One dashboard projection for CLI and agent readers.
use super::mask::{is_timestamp, is_timestamp_scan_id};
use culprit_model::reports::dashboard::{Dashboard, Tile, TileMetric, TileStatus};
use culprit_model::{Engine, disclosure::SqlDisclosure, hide_secrets};
use culprit_model::{error::Result, t};

/// Write the tile again from its recipes, and say whether the takeaway is still its sentence. Without a recipe, the
/// measurements stand for it, or the status when there are none.
fn share_tile(tile: &mut Tile, engine: Engine) -> bool {
    let [title, takeaway, detail] = tile.shared_words(engine.grammar(), &known_error(engine));
    tile.title = title.unwrap_or_else(|| tile.key.label());
    tile.detail = detail;
    tile.next = None;
    tile.metrics = tile.metrics.iter().filter_map(TileMetric::public_measurement).collect();
    let is_sentence = takeaway.is_some();
    tile.takeaway = takeaway.unwrap_or_else(|| measured_takeaway(tile));
    is_sentence
}

/// The code and name of an error that the engine documents, as in the title of its finding.
fn known_error(engine: Engine) -> impl Fn(&str) -> Option<String> {
    move |error| culprit_core::redact::public_error_label(engine.spec(), error)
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

/// The dashboard of a scan of `engine`, as a reader with this policy sees it.
pub fn project(dashboard: &mut Dashboard, engine: Engine, policy: SqlDisclosure) -> Result<()> {
    if policy.allows_original() {
        return Ok(());
    }
    dashboard.product = culprit_model::without_secrets(&dashboard.product).into_owned();
    hide_secrets([&mut dashboard.database]);
    if !is_timestamp(&dashboard.taken_at) {
        dashboard.taken_at = policy.opaque(&dashboard.taken_at).to_owned();
    }
    if !is_timestamp_scan_id(&dashboard.report_id) {
        hide_secrets([&mut dashboard.report_id]);
    }
    if let Some(coverage) = &mut dashboard.coverage {
        *coverage = policy.report_text(coverage);
    }
    let mut measured = Vec::new();
    for tile in &mut dashboard.tiles {
        if !share_tile(tile, engine) {
            measured.push(tile.key);
        }
        // A plug-in's statement can quote another engine's SQL, and the tile doesn't say whose. Its finding does.
        let own = tile.fix_sql.as_ref().filter(|sql| sql.as_advice().is_some());
        tile.fix_sql = own.map(|sql| policy.redact_suggested(sql)).transpose()?;
        for item in &mut tile.items {
            let [label, value] = item.shared_words(engine.grammar(), &known_error(engine));
            item.label = label.unwrap_or_else(|| policy.opaque(&item.label).into());
            item.value = value;
            item.at = item.at.take().filter(|at| is_timestamp(at));
            hide_secrets(std::iter::once(&mut item.id).chain(&mut item.finding_id));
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
    use culprit_model::reports::dashboard::{ItemKind, TileItem, TileKey};
    use culprit_model::{i18n::ReportText, t};

    use super::*;
    use crate::fixture_admission::{admit_report, analyze_fixture, fixture_engine};

    #[test]
    fn a_live_tile_names_its_session_and_links_to_its_finding() {
        let report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap());
        let mut dashboard = crate::dashboard_report_in(&admit_report(&report));
        let owner = fixture_engine(&dashboard.engine);
        let original = report.findings[0].id.to_string();
        let mut session = TileItem::new(ItemKind::Session, "private-session", "");
        session.finding_id = Some(original.clone());
        let mut live = dashboard.tiles[0].clone();
        live.key = TileKey::Now;
        live.items = vec![session];
        dashboard.tiles.retain(|tile| tile.key != TileKey::Now);
        dashboard.tiles.push(live);

        project(&mut dashboard, owner, SqlDisclosure::redacted(owner)).unwrap();
        let item = &dashboard.tile(TileKey::Now).unwrap().items[0];
        assert_eq!(item.id, "private-session");
        assert_eq!(item.finding_id.as_ref(), Some(&original));
        assert_eq!(dashboard.database, report.snapshot.server.database);
    }

    /// The tile says what the title of the finding says. An error that nobody documents can quote a value, so it's hidden in
    /// both.
    #[test]
    fn a_shared_tile_names_a_documented_error_like_the_title_of_its_finding() {
        const FIXTURE: &str = include_str!("../../../../fixtures/mysql-demo.report.json");
        let recorded: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        for (error, shown) in [("1205 lock wait timeout", "1205 lock wait timeout"), ("4217 alice", "[redacted]")] {
            let mut snapshot = recorded["snapshot"].clone();
            let queries = snapshot["workload"]["queries"].as_array_mut().unwrap();
            let failing = queries.iter_mut().find(|query| query["costs"]["top_error"].is_string()).unwrap();
            failing["costs"]["top_error"] = error.into();
            let report = analyze_fixture(serde_json::from_value(snapshot).unwrap());
            let admitted = admit_report(&report);
            let mut dashboard = crate::dashboard_report_in(&admitted);
            let owner = fixture_engine(&dashboard.engine);
            project(&mut dashboard, owner, SqlDisclosure::redacted(owner)).unwrap();
            let published = crate::presentation::disclosure::report(&admitted).unwrap();
            let failing = published.findings.iter().find(|f| f.id.starts_with("failing-query")).unwrap();
            let expected = format!("An update of orders fails 28% of the time ({shown})");
            assert_eq!(failing.title, expected);
            let tiles = serde_json::to_string(&dashboard.tiles).unwrap();
            assert!(tiles.contains(&expected), "{tiles}");
            assert!(!tiles.contains("alice"));
        }
    }

    /// Culprit's own SQL is shown, without a value in it. Only the finding knows how to mask a plug-in's statement.
    #[test]
    fn a_shared_tile_shows_the_sql_that_culprit_wrote_without_its_values() {
        use culprit_model::{AdviceIdentifierQuote, AdviceSql, SuggestedSql};
        let report =
            analyze_fixture(serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap());
        let admitted = admit_report(&report);
        let owner = fixture_engine(&report.snapshot.server.engine);
        let policy = SqlDisclosure::redacted(owner);
        let mut advice = AdviceSql::builder();
        advice.identifier("orders", AdviceIdentifierQuote::Engine);
        advice.expression(" = 'lost'");
        for (sql, shown) in [
            (SuggestedSql::advice(advice.build()), Some("[orders] = '?'")),
            (SuggestedSql::user_statement("SELECT total FROM orders"), None),
        ] {
            let mut dashboard = crate::dashboard_report_in(&admitted);
            for tile in &mut dashboard.tiles {
                tile.fix_sql = Some(sql.clone());
            }
            project(&mut dashboard, owner, policy).unwrap();
            assert!(dashboard.tile(TileKey::Statistics).is_some());
            for tile in &dashboard.tiles {
                let shared = tile.fix_sql.as_ref().map(|sql| policy.present_suggested(sql).unwrap());
                assert_eq!(shared.as_deref(), shown, "{:?}", tile.key);
            }
        }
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

        project(&mut dashboard, owner, SqlDisclosure::redacted(owner)).unwrap();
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

        project(&mut dashboard, owner, policy).unwrap();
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

        let mut granted = dashboard.clone();
        struct Grant;
        impl culprit_model::disclosure::QueryAccess for Grant {
            fn allows_original_sql(&self, owner: &culprit_model::EngineId) -> bool {
                owner == &culprit_portable_roster::engine_ids::POSTGRES
            }
        }
        project(&mut granted, owner, SqlDisclosure::at_publication(owner, &Grant)).unwrap();
        assert_eq!(granted, dashboard);

        project(&mut dashboard, owner, SqlDisclosure::redacted(owner)).unwrap();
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
