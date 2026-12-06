//! The dashboard's waits tile.

use super::{
    Capability, ItemKind, Profile, Tile, TileItem, TileKey, TileMetric, TileStatus, WaitScope, family_in, format,
    is_off, missing_reason, setting, t,
};
use crate::{SnapshotDraft as Snapshot, waits::WaitClass};

/// Waiting of `ms` is a real amount over the stretch the report covers: about a minute a day, over at least an hour of
/// it. A sample taken just now needs a second of waiting in it.
fn material(s: &Snapshot, scope: WaitScope, ms: f64) -> bool {
    let hours = match scope {
        WaitScope::Window | WaitScope::Statements => s.workload.as_ref().and_then(|w| w.measurement_hours()),
        WaitScope::SinceStartup => s.pressure.as_ref().and_then(|p| p.uptime_hours),
        WaitScope::Sampled => return ms >= 1_000.0,
    };
    hours.filter(|h| *h >= crate::RATE_MIN_HOURS).is_some_and(|h| ms / h * 24.0 >= 60_000.0)
}

pub(super) fn waits(s: &Snapshot, owner: crate::ResolvedEngine, profile: &Profile) -> Tile {
    let report = crate::analysis::waits::explain_with(s, owner, profile);
    if let Some(activity) = report.as_ref().and_then(|r| r.activity.as_ref()) {
        let p = &activity.period;
        let takeaway = activity.categories.first().map_or_else(
            || t!("view.dashboard.waits.activity_none"),
            |c| t!("view.dashboard.waits.activity_share", category = &c.label, share = format::percent(c.share)),
        );
        let mut tile = Tile::new(TileKey::Waits, TileStatus::Info, takeaway);
        tile.title = t!("view.dashboard.waits.activity_title");
        let sample = |at: Option<&str>| at.map_or_else(|| t!("view.dashboard.unavailable"), str::to_string);
        let mut detail = vec![t!(
            "view.dashboard.waits.activity_period",
            source = &p.source,
            first = sample(p.first_sample.as_deref()),
            last = sample(p.last_sample.as_deref())
        )];
        if p.partial {
            detail.push(t!("view.dashboard.waits.partial"));
        }
        detail.push(t!("view.dashboard.waits.activity_scope"));
        tile.detail = Some(detail.join(" "));
        tile.metrics = vec![
            TileMetric::new(
                "observations",
                &t!("view.dashboard.waits.metric.observations"),
                Some(p.observations),
                format::count(p.observations),
            ),
            TileMetric::new(
                "sample-weight",
                &t!("view.dashboard.waits.metric.sample_weight"),
                Some(p.weighted_observations),
                format::count(p.weighted_observations),
            ),
        ];
        tile.items = activity
            .categories
            .iter()
            .take(6)
            .map(|c| {
                let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
                item.share = Some(c.share);
                item.value = Some(t!("view.dashboard.waits.of_sample_weight", share = format::percent(c.share)));
                item
            })
            .collect();
        return tile;
    }
    let report = report.filter(|r| !r.categories.is_empty());
    let Some(r) = report else { return waits_missing(s, owner, profile) };
    let top = &r.categories[0];
    let named = r.categories.iter().find(|c| c.key != WaitClass::Other);
    // The slow log's native lock timer is a recorded total, not a measured portion of query elapsed time.
    if r.scope == WaitScope::Statements
        && s.workload.as_ref().and_then(|workload| workload.kind()) == Some(crate::WorkloadKind::SlowLog)
    {
        let total_ms = r.total_ms.unwrap_or(0.0);
        let takeaway = t!(
            "view.dashboard.waits.mysql_lock_time",
            family = family_in(&s.server, profile),
            duration = format::duration(total_ms)
        );
        let mut tile = Tile::new(TileKey::Waits, TileStatus::Info, takeaway);
        tile.detail = top.detail.clone();
        tile.metrics = vec![TileMetric::new(
            "total",
            &t!("view.dashboard.waits.metric.lock_time"),
            r.total_ms,
            format::duration(total_ms),
        )];
        tile.items = r
            .categories
            .iter()
            .take(6)
            .map(|c| {
                let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
                item.value = Some(format::duration(c.wait_ms));
                item.query_id = c.queries.first().map(|q| q.id.clone());
                item
            })
            .collect();
        return tile;
    }
    let takeaway = if top.key == WaitClass::Other {
        // "Everything else" leading says nothing; say what is known and how much isn't.
        match named {
            Some(c) => t!(
                "view.dashboard.waits.partly_named",
                category = &c.label,
                share = format::percent(c.share),
                other = format::percent(top.share),
                family = family_in(&s.server, profile)
            ),
            None => t!("view.dashboard.waits.unnamed", family = family_in(&s.server, profile)),
        }
    } else {
        match r.categories.get(1).filter(|c| c.share >= 0.05) {
            Some(next) => t!(
                "view.dashboard.waits.most_then",
                top = in_sentence(top.key),
                top_share = format::percent(top.share),
                next = in_sentence(next.key),
                next_share = format::percent(next.share)
            ),
            None => {
                t!("view.dashboard.waits.most", top = in_sentence(top.key), top_share = format::percent(top.share))
            }
        }
    };
    let contended: f64 = r
        .categories
        .iter()
        .filter(|c| matches!(c.key, WaitClass::Lock | WaitClass::Latch | WaitClass::Memory))
        .map(|c| c.share)
        .sum();
    // Contention worth watching is a real amount of it, and this database's: totals since startup are the whole
    // server's (every database on it), except on Azure SQL Database where the server is the database.
    let shared = r.scope == WaitScope::SinceStartup
        && !s.server.platform().is_some_and(|p| p.is_azure_sql_database())
        && profile.abilities().sessions;
    let watch = contended >= 0.25 && !shared && r.total_ms.is_some_and(|ms| material(s, r.scope, contended * ms));
    let status = if watch { TileStatus::Watch } else { TileStatus::Info };
    let mut tile = Tile::new(TileKey::Waits, status, takeaway);
    let lead = if top.key == WaitClass::Other { named.unwrap_or(top) } else { top };
    // Totals since startup cover a different stretch than database time: say which, rather than set them side by side.
    let since_start = r.scope == WaitScope::SinceStartup;
    tile.detail = if since_start {
        Some(format!("{}.", r.source.trim_end_matches('.')))
    } else {
        lead.detail.clone().or_else(|| Some(crate::waits::category_gist_in(lead.key, profile)))
    };
    let label = if since_start {
        t!("view.dashboard.waits.metric.since_start")
    } else {
        t!("view.dashboard.waits.metric.waiting")
    };
    tile.metrics = vec![TileMetric::new(
        "total",
        &label,
        r.total_ms,
        r.total_ms.map(format::duration).unwrap_or_else(|| t!("view.dashboard.unavailable")),
    )];
    tile.items = r
        .categories
        .iter()
        .take(6)
        .map(|c| {
            let mut item = TileItem::new(ItemKind::Wait, c.key.key(), c.label.clone());
            item.value = Some(format::percent(c.share));
            item.share = Some(c.share);
            item.query_id = c.queries.first().map(|q| q.id.clone());
            item
        })
        .collect();
    tile
}

/// A kind of waiting (`WaitClass`) as a sentence names it after its first word: "Most time goes to disk reads".
/// Its own message, never its label lowercased: a language that capitalizes nouns keeps them.
pub(super) fn in_sentence(class: WaitClass) -> String {
    match class {
        WaitClass::Rpc => t!("view.dashboard.waits.category.rpc"),
        WaitClass::Storage => t!("view.dashboard.waits.category.storage"),
        WaitClass::Cpu => t!("view.dashboard.waits.category.cpu"),
        WaitClass::Workers => t!("view.dashboard.waits.category.workers"),
        WaitClass::Io => t!("view.dashboard.waits.category.io"),
        WaitClass::Rows => t!("view.dashboard.waits.category.rows"),
        WaitClass::Lock => t!("view.dashboard.waits.category.lock"),
        WaitClass::Latch => t!("view.dashboard.waits.category.latch"),
        WaitClass::Log => t!("view.dashboard.waits.category.log"),
        WaitClass::LogGovernance => t!("view.dashboard.waits.category.log_governance"),
        WaitClass::Network => t!("view.dashboard.waits.category.network"),
        WaitClass::Parallelism => t!("view.dashboard.waits.category.parallelism"),
        WaitClass::Memory => t!("view.dashboard.waits.category.memory"),
        WaitClass::Compilation => t!("view.dashboard.waits.category.compilation"),
        WaitClass::Other => t!("view.dashboard.waits.category.other"),
    }
}

pub(super) fn waits_missing(s: &Snapshot, owner: crate::ResolvedEngine, profile: &Profile) -> Tile {
    let family = family_in(&s.server, profile);
    use crate::engines::MissingWaitEvidence;
    let mut tile = match crate::native_spec(owner).missing_wait_evidence() {
        MissingWaitEvidence::Unavailable { explanation, source } => {
            let mut tile = Tile::new(TileKey::Waits, TileStatus::Unavailable, crate::i18n::t(explanation, &[]));
            tile.detail = source.and_then(|name| s.source_problem(&[name]));
            tile
        }
        MissingWaitEvidence::SampledSessions => {
            let mut tile = Tile::new(TileKey::Waits, TileStatus::Unavailable, t!("view.dashboard.waits.postgres"));
            if is_off(setting(s, "track_io_timing")) {
                // Where it is set: ALTER SYSTEM on a server of one's own, the platform's settings on a managed one.
                let change = crate::analysis::support::setting_change_in(&s.server, "track_io_timing", "on", profile);
                tile.detail = Some([t!("view.dashboard.waits.postgres_io_timing"), change.how].join(" "));
                tile.fix_sql = change.sql;
            } else {
                tile.detail = Some(t!("view.dashboard.waits.postgres_sample"));
            }
            tile
        }
        MissingWaitEvidence::InstrumentedWaits => match missing_reason(s, Capability::PerformanceSchema)
            .or_else(|| missing_reason(s, Capability::WaitStats))
        {
            Some(m) => {
                let mut tile = Tile::new(
                    TileKey::Waits,
                    TileStatus::Unavailable,
                    t!("view.dashboard.waits.not_counting", family = family, reason = m.reason.clone()),
                );
                tile.detail = m.fix.as_ref().map(ToString::to_string);
                tile
            }
            None => Tile::new(
                TileKey::Waits,
                TileStatus::Unavailable,
                t!("view.dashboard.waits.none_recorded", family = family),
            ),
        },
        MissingWaitEvidence::WaitCounters => match missing_reason(s, Capability::WaitStats) {
            Some(m) => {
                let mut tile = Tile::new(
                    TileKey::Waits,
                    TileStatus::Unavailable,
                    t!("view.dashboard.waits.unreadable", reason = m.reason.clone()),
                );
                tile.detail = m.fix.as_ref().map(ToString::to_string);
                tile
            }
            None => Tile::new(TileKey::Waits, TileStatus::Unavailable, t!("view.dashboard.waits.none")),
        },
    };
    if tile.detail.is_none() && profile.abilities().sessions {
        tile.detail = Some(t!("view.dashboard.waits.sample_instead"));
    }
    tile
}

#[cfg(test)]
mod tests {
    use super::{Capability, TileStatus, waits};

    #[test]
    fn slow_log_native_lock_totals_do_not_become_elapsed_shares_or_pressure_grades() {
        for product in ["MySQL 8.0.28", "MariaDB 11.8.9"] {
            let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MYSQL);
            snapshot.server.product = product.into();
            snapshot.server.capabilities.retain(|capability| *capability != Capability::PerformanceSchema);
            let workload = snapshot.workload.as_mut().unwrap();
            workload.kind = Some(crate::WorkloadKind::SlowLog);
            workload.total_time_ms = 1_000.0;
            snapshot.waits = vec![crate::WaitStat {
                mechanism: None,
                category: culprit_model::waits::WaitClass::Lock.category().into(),
                wait_type: Some("native lock time".into()),
                wait_ms: Some(6_000.0),
                tasks: None,
            }];
            let tile = waits(&snapshot, crate::analysis::test_engine_access(&snapshot).resolved(), {
                let engine_id = snapshot.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            });
            assert_eq!(tile.status, TileStatus::Info);
            assert_eq!(tile.metrics[0].value, Some(6_000.0));
            assert!(tile.takeaway.contains("6.0 s of native lock time"), "{}", tile.takeaway);
            assert!(!tile.takeaway.contains('%') && !tile.takeaway.contains("of their time"), "{}", tile.takeaway);
        }
    }

    #[test]
    fn native_category_totals_never_become_statement_elapsed_or_cpu_time() {
        for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
            let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
            snapshot.server.engine = engine.clone();
            snapshot.waits = vec![crate::WaitStat {
                mechanism: None,
                category: culprit_model::waits::WaitClass::Io.category().into(),
                wait_type: None,
                wait_ms: Some(6_000.0),
                tasks: None,
            }];
            let tile = waits(&snapshot, crate::analysis::test_engine_access(&snapshot).resolved(), {
                let engine_id = snapshot.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec()
            });
            assert_ne!(tile.metrics[0].label, "Statement execution time", "{engine:?}");
            assert!(
                !tile.detail.as_deref().is_some_and(|detail| detail.contains("including CPU and unclassified time")),
                "{engine:?}"
            );
        }
    }
}
