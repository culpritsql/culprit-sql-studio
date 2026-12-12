//! Portable right-now (live sessions) dashboard tile.

use culprit_check_kit::statement_handle::statement_handle;
use culprit_model::{Profile, catalog_key, changes::short_time, format, t};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
};

pub struct LiveSessionInput<'a> {
    pub id: &'a str,
    pub state: &'a str,
    pub command: Option<&'a str>,
    pub sql: Option<&'a str>,
    pub elapsed_ms: Option<f64>,
    pub transaction_ms: Option<f64>,
    pub blocked_by: Option<&'a str>,
    pub wait_ms: Option<f64>,
}

pub struct BlockingChainInput<'a> {
    pub head: &'a str,
    pub waiters: usize,
    pub longest_wait_ms: Option<f64>,
    pub headline: &'a str,
}

pub struct LiveStateInput<'a> {
    pub taken_at: &'a str,
    pub notes: &'a [String],
    pub sessions: &'a [LiveSessionInput<'a>],
    pub chains: &'a [BlockingChainInput<'a>],
    pub blocking_incomplete: bool,
}

pub fn not_read(profile: &Profile) -> TileOutput {
    if !profile.abilities().sessions {
        let mut tile = TileOutput::new(
            TileKeyOutput::Now,
            TileStatusOutput::Unavailable,
            t!("view.dashboard.now.serverless", engine = profile.label().to_string()),
        );
        tile.detail = Some(t!("view.dashboard.now.serverless_detail"));
        return tile;
    }
    let mut tile = TileOutput::new(TileKeyOutput::Now, TileStatusOutput::Info, t!("view.dashboard.now.not_read"));
    tile.detail = Some(t!("view.dashboard.now.not_read_detail"));
    tile
}

pub fn without_now_tile(reason: &str) -> TileOutput {
    let mut tile = TileOutput::new(
        TileKeyOutput::Now,
        TileStatusOutput::Unavailable,
        t!("view.dashboard.now.unreadable", reason = reason),
    );
    tile.detail = Some(t!("view.dashboard.now.unreadable_detail"));
    tile
}

pub fn idle_in_transaction(s: &LiveSessionInput<'_>) -> bool {
    s.transaction_ms.is_some() && (s.state.starts_with("idle in transaction") || s.state == "sleeping")
}

pub fn running(s: &LiveSessionInput<'_>) -> bool {
    s.state != "idle" && s.state != "sleeping" && !s.state.starts_with("idle in transaction")
}

/// Sessions right now: blocking first, then an idle open transaction, then what runs.
pub fn now(live: &LiveStateInput<'_>) -> TileOutput {
    let active: Vec<&LiveSessionInput<'_>> = live.sessions.iter().filter(|s| running(s)).collect();
    let blocked = live.sessions.iter().filter(|s| s.blocked_by.is_some()).count();
    let idle_tx: Vec<&LiveSessionInput<'_>> = live.sessions.iter().filter(|s| idle_in_transaction(s)).collect();
    let longest = active
        .iter()
        .filter(|s| s.blocked_by.is_none())
        .max_by(|a, b| a.elapsed_ms.unwrap_or(0.0).total_cmp(&b.elapsed_ms.unwrap_or(0.0)));
    let oldest_idle =
        idle_tx.iter().max_by(|a, b| a.transaction_ms.unwrap_or(0.0).total_cmp(&b.transaction_ms.unwrap_or(0.0)));
    let chains = live.chains;

    let (status, takeaway) = if let Some(chain) = chains.first() {
        let status = blocking_status(chain.waiters, chain.longest_wait_ms);
        (status, chain.headline.to_string())
    } else if blocked > 0 {
        (
            blocking_status(
                blocked,
                live.sessions
                    .iter()
                    .filter(|s| s.blocked_by.is_some())
                    .filter_map(|s| s.wait_ms)
                    .max_by(f64::total_cmp),
            ),
            t!("view.dashboard.now.blocked", n = blocked, count = blocked.to_string()),
        )
    } else if let Some(s) = oldest_idle.filter(|s| s.transaction_ms.unwrap_or(0.0) >= 600_000.0) {
        (
            TileStatusOutput::Watch,
            t!(
                "view.dashboard.now.idle_transaction",
                session = s.id,
                duration = format::duration(s.transaction_ms.unwrap_or(0.0))
            ),
        )
    } else if live.blocking_incomplete {
        (TileStatusOutput::Info, t!("view.dashboard.now.incomplete"))
    } else if active.is_empty() {
        (TileStatusOutput::Good, t!("view.dashboard.now.quiet"))
    } else {
        let (n, count) = (active.len(), active.len().to_string());
        let takeaway = match longest.and_then(|s| s.elapsed_ms) {
            Some(ms) if ms >= 1_000.0 => {
                t!("view.dashboard.now.running_longest", n = n, count = count, duration = format::duration(ms))
            }
            _ => t!("view.dashboard.now.running", n = n, count = count),
        };
        (TileStatusOutput::Good, takeaway)
    };
    let mut tile = TileOutput::new(TileKeyOutput::Now, status, takeaway);
    let long_idle = idle_tx.iter().filter(|s| s.transaction_ms.is_some_and(|ms| ms >= 600_000.0)).count();
    tile.metrics = vec![
        TileMetricOutput::measured(
            "active",
            catalog_key!("view.dashboard.now.metric.running"),
            Some(active.len() as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "blocked",
            catalog_key!("view.dashboard.now.metric.blocked"),
            (!live.blocking_incomplete).then_some(blocked as f64),
            if live.blocking_incomplete { MetricFormat::AtLeast(blocked) } else { MetricFormat::Integer },
        ),
        TileMetricOutput::measured(
            "idle-in-transaction",
            catalog_key!("view.dashboard.now.metric.idle"),
            Some(idle_tx.len() as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "long-idle-in-transaction",
            catalog_key!("view.dashboard.now.metric.long_idle"),
            Some(long_idle as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "sessions",
            catalog_key!("view.dashboard.now.metric.sessions"),
            Some(live.sessions.len() as f64),
            MetricFormat::Integer,
        ),
    ];
    let mut items: Vec<TileItemOutput> = chains
        .iter()
        .take(3)
        .map(|c| {
            let mut item = TileItemOutput::new(ItemKindOutput::Session, c.head, c.headline);
            item.value = Some(t!("view.dashboard.now.waiting", count = c.waiters.to_string()));
            item.status = Some(blocking_status(c.waiters, c.longest_wait_ms));
            item
        })
        .collect();
    let mut longest_first = active;
    longest_first.sort_by(|a, b| b.elapsed_ms.unwrap_or(0.0).total_cmp(&a.elapsed_ms.unwrap_or(0.0)));
    items.extend(longest_first.iter().filter(|s| !chains.iter().any(|c| c.head == s.id)).take(3).map(|s| {
        let label = s
            .sql
            .map(statement_handle)
            .unwrap_or_else(|| s.command.map(ToString::to_string).unwrap_or_else(|| s.state.to_string()));
        let mut item = TileItemOutput::new(
            ItemKindOutput::Session,
            s.id,
            t!("view.dashboard.now.session", session = s.id, label = label),
        );
        item.value = s.elapsed_ms.map(format::duration);
        item.status = Some(if s.blocked_by.is_some() { blocking_status(1, s.wait_ms) } else { TileStatusOutput::Good });
        item
    }));
    tile.items = items;
    // The time it was read, then what the read couldn't see (a space after it, as ever, when there is nothing).
    let read = t!("view.dashboard.now.read_at", time = short_time(live.taken_at));
    tile.detail = Some(format!("{read} {}", live.notes.join(" ")));
    tile
}

fn blocking_status(waiters: usize, ms: Option<f64>) -> TileStatusOutput {
    if ms.is_some_and(|ms| ms >= 30_000.0) {
        TileStatusOutput::Bad
    } else if waiters >= 5 || ms.is_some_and(|ms| ms >= 1000.0) {
        TileStatusOutput::Watch
    } else {
        TileStatusOutput::Info
    }
}
