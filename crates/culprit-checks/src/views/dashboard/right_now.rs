//! Portable right-now (live sessions) dashboard tile.

use culprit_check_kit::statement_handle::statement_handle;
use culprit_model::{Profile, catalog_key, changes::short_time, format, profile::SessionActivity, t};

use culprit_model::reports::dashboard::{
    Dashboard, ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus,
};

use culprit_protocol::{Session, blocking::BlockingChain};
use std::collections::HashSet;

const LONG_IDLE_MS: f64 = 10.0 * 60_000.0;
const LONG_RUNNING_MS: f64 = 1_000.0;
const VISIBLE_ROWS_PER_GROUP: usize = 3;

pub struct LiveStateInput<'a, Native> {
    pub taken_at: &'a str,
    pub notes: &'a [String],
    pub sessions: &'a [Session],
    pub chains: &'a [BlockingChain<Native>],
    pub blocking_incomplete: bool,
}

#[derive(Default)]
struct Activity<'a> {
    running: usize,
    longest_running_ms: Option<f64>,
    blocked: usize,
    longest_wait_ms: Option<f64>,
    idle: usize,
    long_idle: usize,
    oldest_idle: Option<(&'a str, f64)>,
    visible: Vec<&'a Session>,
}

impl<'a> Activity<'a> {
    fn from_read<Native>(profile: &Profile, live: &LiveStateInput<'a, Native>) -> Self {
        let heads: HashSet<_> = live.chains.iter().map(|chain| chain.head.as_str()).collect();
        let mut activity = Self::default();
        for session in live.sessions {
            if session.blocked_by.is_some() {
                activity.blocked += 1;
                record_longest(&mut activity.longest_wait_ms, session.wait_ms);
            }
            match session.activity_in(profile) {
                SessionActivity::Running => {
                    activity.running += 1;
                    if session.blocked_by.is_none() {
                        record_longest(&mut activity.longest_running_ms, session.elapsed_ms);
                    }
                    if !heads.contains(session.id.as_str()) {
                        activity.consider_visible(session);
                    }
                }
                SessionActivity::IdleInTransaction => activity.record_idle(session),
                SessionActivity::Idle => {}
            }
        }
        activity
    }

    fn record_idle(&mut self, session: &'a Session) {
        let Some(ms) = session.transaction_ms else { return };
        self.idle += 1;
        if ms >= LONG_IDLE_MS {
            self.long_idle += 1;
        }
        if self.oldest_idle.is_none_or(|(_, previous)| ms.total_cmp(&previous).is_ge()) {
            self.oldest_idle = Some((&session.id, ms));
        }
    }

    /// Keep encounter order for equal durations and discard rows beyond the display limit.
    fn consider_visible(&mut self, session: &'a Session) {
        let elapsed = session.elapsed_ms.unwrap_or_default();
        let slot =
            self.visible.partition_point(|other| other.elapsed_ms.unwrap_or_default().total_cmp(&elapsed).is_ge());
        if slot < VISIBLE_ROWS_PER_GROUP {
            self.visible.insert(slot, session);
            self.visible.truncate(VISIBLE_ROWS_PER_GROUP);
        }
    }
}

fn record_longest(longest: &mut Option<f64>, measurement: Option<f64>) {
    if let Some(ms) = measurement
        && longest.is_none_or(|current| ms.total_cmp(&current).is_gt())
    {
        *longest = Some(ms);
    }
}

pub fn not_read(profile: &Profile) -> Tile {
    if !profile.abilities().sessions {
        let mut tile = Tile::new(
            TileKey::Now,
            TileStatus::Unavailable,
            t!("view.dashboard.now.serverless", engine = profile.label().to_string()),
        );
        tile.detail = Some(t!("view.dashboard.now.serverless_detail"));
        return tile;
    }
    let mut tile = Tile::new(TileKey::Now, TileStatus::Info, t!("view.dashboard.now.not_read"));
    tile.detail = Some(t!("view.dashboard.now.not_read_detail"));
    tile
}

fn without_now_tile(reason: &str) -> Tile {
    let mut tile =
        Tile::new(TileKey::Now, TileStatus::Unavailable, t!("view.dashboard.now.unreadable", reason = reason));
    tile.detail = Some(t!("view.dashboard.now.unreadable_detail"));
    tile
}

/// Sessions right now: blocking first, then an idle open transaction, then what runs.
pub fn now<Native>(profile: &Profile, live: LiveStateInput<'_, Native>) -> Tile {
    let activity = Activity::from_read(profile, &live);
    let blocked = activity.blocked;
    let chains = live.chains;

    let (status, takeaway) = if let Some(chain) = chains.first() {
        let status = blocking_status(chain.waiters as usize, chain.longest_wait_ms);
        (status, chain.headline.clone())
    } else if blocked > 0 {
        (
            blocking_status(blocked, activity.longest_wait_ms),
            t!("view.dashboard.now.blocked", n = blocked, count = blocked.to_string()),
        )
    } else if let Some((id, ms)) = activity.oldest_idle.filter(|(_, ms)| *ms >= LONG_IDLE_MS) {
        (TileStatus::Watch, t!("view.dashboard.now.idle_transaction", session = id, duration = format::duration(ms)))
    } else if live.blocking_incomplete {
        (TileStatus::Info, t!("view.dashboard.now.incomplete"))
    } else if activity.running == 0 {
        (TileStatus::Good, t!("view.dashboard.now.quiet"))
    } else {
        let (n, count) = (activity.running, activity.running.to_string());
        let takeaway = match activity.longest_running_ms {
            Some(ms) if ms >= LONG_RUNNING_MS => {
                t!("view.dashboard.now.running_longest", n = n, count = count, duration = format::duration(ms))
            }
            _ => t!("view.dashboard.now.running", n = n, count = count),
        };
        (TileStatus::Good, takeaway)
    };
    let mut tile = Tile::new(TileKey::Now, status, takeaway);
    tile.metrics = vec![
        TileMetric::measured(
            "active",
            catalog_key!("view.dashboard.now.metric.running"),
            Some(activity.running as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "blocked",
            catalog_key!("view.dashboard.now.metric.blocked"),
            (!live.blocking_incomplete).then_some(blocked as f64),
            if live.blocking_incomplete { MetricFormat::AtLeast(blocked) } else { MetricFormat::Integer },
        ),
        TileMetric::measured(
            "idle-in-transaction",
            catalog_key!("view.dashboard.now.metric.idle"),
            Some(activity.idle as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "long-idle-in-transaction",
            catalog_key!("view.dashboard.now.metric.long_idle"),
            Some(activity.long_idle as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "sessions",
            catalog_key!("view.dashboard.now.metric.sessions"),
            Some(live.sessions.len() as f64),
            MetricFormat::Integer,
        ),
    ];
    let mut items: Vec<TileItem> = chains
        .iter()
        .take(VISIBLE_ROWS_PER_GROUP)
        .map(|c| {
            let mut item = TileItem::new(ItemKind::Session, &c.head, &c.headline);
            item.value = Some(t!("view.dashboard.now.waiting", count = c.waiters.to_string()));
            item.status = Some(blocking_status(c.waiters as usize, c.longest_wait_ms));
            item
        })
        .collect();
    items.extend(activity.visible.into_iter().map(|s| {
        let label =
            s.sql.as_deref().map(statement_handle).unwrap_or_else(|| s.command.as_ref().unwrap_or(&s.state).clone());
        let mut item =
            TileItem::new(ItemKind::Session, &s.id, t!("view.dashboard.now.session", session = &s.id, label = label));
        item.value = s.elapsed_ms.map(format::duration);
        item.status = Some(if s.blocked_by.is_some() { blocking_status(1, s.wait_ms) } else { TileStatus::Good });
        item
    }));
    tile.items = items;
    // The time it was read, then what the read couldn't see (a space after it, as ever, when there is nothing).
    let read = t!("view.dashboard.now.read_at", time = short_time(live.taken_at));
    tile.detail = Some(format!("{read} {}", live.notes.join(" ")));
    tile
}

fn blocking_status(waiters: usize, ms: Option<f64>) -> TileStatus {
    const BLOCKING_BAD_MS: f64 = 30_000.0;
    const BLOCKING_WATCH_MS: f64 = 1_000.0;
    const BLOCKING_WATCH_COUNT: usize = 5;
    if ms.is_some_and(|ms| ms >= BLOCKING_BAD_MS) {
        TileStatus::Bad
    } else if waiters >= BLOCKING_WATCH_COUNT || ms.is_some_and(|ms| ms >= BLOCKING_WATCH_MS) {
        TileStatus::Watch
    } else {
        TileStatus::Info
    }
}

/// Re-rank attention whenever the live result replaces the selected dashboard's previous reading.
pub fn with_now<Native>(profile: &Profile, dashboard: &mut Dashboard, live: LiveStateInput<'_, Native>) {
    replace_now(dashboard, now(profile, live));
}

pub fn without_now(dashboard: &mut Dashboard, reason: &str) {
    replace_now(dashboard, without_now_tile(reason));
}

fn replace_now(dashboard: &mut Dashboard, tile: Tile) {
    match dashboard.tiles.iter_mut().find(|t| t.key == TileKey::Now) {
        Some(slot) => *slot = tile,
        None => dashboard.tiles.push(tile),
    }
    super::summarize(dashboard);
}
