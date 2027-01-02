//! Portable right-now (live sessions) dashboard tile.

use crate::blocking::blocking_status;
use culprit_check_kit::statement_handle::statement_handle;
use culprit_model::{Profile, catalog_key, changes::short_time, format, i18n::ReportText, profile::SessionActivity, t};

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
    /// Why the sessions of others are missing, if this login may not see what they do.
    pub unseen_sessions: Option<&'a ReportText>,
    pub notes: &'a [ReportText],
    pub sessions: &'a [Session],
    pub chains: &'a [BlockingChain<Native>],
    /// How many sessions wait for another one, across all chains.
    pub waiting: u32,
    pub blocking_incomplete: bool,
}

#[derive(Default)]
struct Activity<'a> {
    running: usize,
    longest_running_ms: Option<f64>,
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
                SessionActivity::Idle | SessionActivity::Unknown => {}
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
    Tile::worded(|| {
        let takeaway = t!("view.dashboard.now.unreadable", reason = reason);
        let mut tile = Tile::new(TileKey::Now, TileStatus::Unavailable, takeaway);
        tile.detail = Some(t!("view.dashboard.now.unreadable_detail"));
        tile
    })
}

/// Sessions right now: blocking first, then an idle open transaction, then what runs.
pub fn now<Native>(profile: &Profile, live: LiveStateInput<'_, Native>) -> Tile {
    Tile::worded(|| word_now(profile, &live))
}

fn word_now<Native>(profile: &Profile, live: &LiveStateInput<'_, Native>) -> Tile {
    let activity = Activity::from_read(profile, live);
    let blocked = live.waiting;
    let chains = live.chains;

    let (status, takeaway) = if let Some(chain) = chains.first() {
        (chain.status, chain.headline.to_string())
    } else if let Some((id, ms)) = activity.oldest_idle.filter(|(_, ms)| *ms >= LONG_IDLE_MS) {
        (TileStatus::Watch, t!("view.dashboard.now.idle_transaction", session = id, duration = format::duration(ms)))
    } else if live.blocking_incomplete {
        (TileStatus::Info, t!("view.dashboard.now.incomplete"))
    } else if activity.running == 0 {
        (TileStatus::Good, t!("view.dashboard.now.quiet"))
    } else {
        let (n, count) = (activity.running, format::digits(activity.running.to_string()));
        let takeaway = match activity.longest_running_ms {
            Some(ms) if ms >= LONG_RUNNING_MS => {
                t!("view.dashboard.now.running_longest", n = n, count = count, duration = format::duration(ms))
            }
            _ => t!("view.dashboard.now.running", n = n, count = count),
        };
        (TileStatus::Good, takeaway)
    };
    let mut tile = Tile::new(TileKey::Now, status, takeaway);
    let counted = |count: usize, is_all: bool| match is_all {
        true => (Some(count as f64), MetricFormat::Integer),
        false => (None, MetricFormat::AtLeast(count)),
    };
    let sees_everybody = live.unseen_sessions.is_none();
    let metrics = [
        ("active", catalog_key!("view.dashboard.now.metric.running"), counted(activity.running, sees_everybody)),
        (
            "blocked",
            catalog_key!("view.dashboard.now.metric.blocked"),
            counted(blocked as usize, !live.blocking_incomplete),
        ),
        ("idle-in-transaction", catalog_key!("view.dashboard.now.metric.idle"), counted(activity.idle, sees_everybody)),
        (
            "long-idle-in-transaction",
            catalog_key!("view.dashboard.now.metric.long_idle"),
            counted(activity.long_idle, sees_everybody),
        ),
        ("sessions", catalog_key!("view.dashboard.now.metric.sessions"), counted(live.sessions.len(), sees_everybody)),
    ];
    tile.metrics = metrics.map(|(key, label, (value, format))| TileMetric::measured(key, label, value, format)).into();
    let mut items: Vec<TileItem> = chains
        .iter()
        .take(VISIBLE_ROWS_PER_GROUP)
        .map(|c| {
            let mut item = TileItem::new(ItemKind::Session, &c.head, c.headline.to_string());
            item.value = Some(t!("view.dashboard.now.waiting", count = format::digits(c.waiters.to_string())));
            item.status = Some(c.status);
            item
        })
        .collect();
    items.extend(activity.visible.into_iter().map(|s| {
        let label = match &s.sql {
            Some(sql) => statement_handle(sql, profile.grammar()),
            None => s.command.as_ref().unwrap_or(&s.state).clone(),
        };
        let mut item =
            TileItem::new(ItemKind::Session, &s.id, t!("view.dashboard.now.session", session = &s.id, label = label));
        item.value = s.elapsed_ms.map(format::duration);
        item.status = Some(if s.blocked_by.is_some() { blocking_status(1, s.wait_ms) } else { TileStatus::Good });
        item
    }));
    tile.items = items;
    // The time it was read, then what the read couldn't see.
    let read = t!("view.dashboard.now.read_at", time = short_time(live.taken_at));
    let notes = live.unseen_sessions.into_iter().chain(live.notes).map(|note| note.message().render());
    tile.detail = Some(std::iter::once(read).chain(notes).collect::<Vec<_>>().join(" "));
    tile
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

#[cfg(test)]
mod tests;
