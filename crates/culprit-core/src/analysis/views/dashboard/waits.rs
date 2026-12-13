//! Core adapter for the dashboard's waits tile and engine-specific missing-waits tile.

use culprit_checks::views::dashboard::waits::{WaitsTileInput, waits as portable_waits};
use culprit_model::{Capability, Profile, WaitScope, format, t};

use super::{Snapshot, missing_reason};
use culprit_checks::views::dashboard::family_in;
use culprit_model::reports::dashboard::{Tile, TileKey, TileStatus};

pub(super) fn waits(s: &Snapshot, owner: culprit_model::ResolvedEngine, profile: &Profile) -> Tile {
    let report = crate::analysis::waits::explain_with(s, owner, profile);
    let slow_log_lock_takeaway = report.as_ref().and_then(|r| {
        (r.scope == WaitScope::Statements
            && s.workload.as_ref().and_then(|w| w.kind()) == Some(culprit_model::WorkloadKind::SlowLog))
        .then(|| {
            t!(
                "view.dashboard.waits.mysql_lock_time",
                family = family_in(&s.server, profile),
                duration = format::duration(r.total_ms.unwrap_or(0.0))
            )
        })
    });
    let shared_since_startup = report.as_ref().is_some_and(|r| r.scope == WaitScope::SinceStartup)
        && !s.server.platform().is_some_and(|p| p.is_azure_sql_database())
        && profile.abilities().sessions;
    match portable_waits(WaitsTileInput {
        report: report.as_ref(),
        server: &s.server,
        profile,
        workload_hours: s.workload.as_ref().and_then(|w| w.measurement_hours()),
        uptime_hours: s.pressure.as_ref().and_then(|p| p.uptime_hours),
        shared_since_startup,
        slow_log_lock_takeaway,
    }) {
        Some(tile) => tile,
        None => waits_missing(s, owner, profile),
    }
}

pub(super) fn waits_missing(s: &Snapshot, owner: culprit_model::ResolvedEngine, profile: &Profile) -> Tile {
    let family = family_in(&s.server, profile);
    use culprit_check_kit::wait_policy::MissingWaitEvidence;
    let mut tile = match crate::native_spec(owner).waits().missing {
        MissingWaitEvidence::Unavailable { explanation, source } => {
            let mut tile = Tile::new(TileKey::Waits, TileStatus::Unavailable, culprit_model::i18n::t(explanation, &[]));
            tile.detail = source.and_then(|name| s.source_problem(&[name]));
            tile
        }
        MissingWaitEvidence::SampledSessions => {
            let mut tile = Tile::new(TileKey::Waits, TileStatus::Unavailable, t!("view.dashboard.waits.postgres"));
            if s.setting("track_io_timing").is_some_and(|setting| setting.is_off()) {
                let change = culprit_check_kit::settings::setting_change(
                    &s.server,
                    "track_io_timing",
                    &profile.setting_on(),
                    profile,
                );
                tile.detail = Some([t!("view.dashboard.waits.postgres_io_timing"), change.how].join(" "));
                tile.fix_sql = change.sql.map(culprit_model::SuggestedSql::advice);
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
    use super::{Capability, waits};
    use culprit_model::reports::dashboard::TileStatus;

    #[test]
    fn slow_log_native_lock_totals_do_not_become_elapsed_shares_or_pressure_grades() {
        for product in ["MySQL 8.0.28", "MariaDB 11.8.9"] {
            let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
            snapshot.server.product = product.into();
            snapshot.server.capabilities.retain(|capability| *capability != Capability::PerformanceSchema);
            let workload = snapshot.workload.as_mut().unwrap();
            workload.kind = Some(culprit_model::WorkloadKind::SlowLog);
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
            let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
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
