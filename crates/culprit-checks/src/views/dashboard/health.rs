//! Portable health dashboard tile.

use culprit_model::{
    Profile, Severity, catalog_key, format,
    resources::{Signal, SignalStatus, signal_id},
    t,
};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    severity_status, signal_status, signal_value,
};

pub struct OperationalHealthFinding<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub severity: Severity,
    pub actionable: bool,
}

pub struct HeldCleanupFinding<'a> {
    pub title: &'a str,
    pub severity: Severity,
}

pub struct OldestTransactionInput {
    pub seconds: f64,
    pub state_words: Option<String>,
}

pub struct HealthTileInput<'a> {
    pub signals: Option<&'a [Signal]>,
    pub oldest_transaction: Option<OldestTransactionInput>,
    pub has_operational_health: bool,
    pub profile: &'a Profile,
    pub missing_note: Option<String>,
    pub held_cleanup_finding: Option<HeldCleanupFinding<'a>>,
    pub operational_findings: &'a [OperationalHealthFinding<'a>],
}

pub fn health(input: HealthTileInput<'_>) -> TileOutput {
    let profile = input.profile;
    let Some(raw_signals) = input.signals else {
        if input.has_operational_health {
            return attach_operational(
                input.operational_findings,
                TileOutput::new(TileKeyOutput::Health, TileStatusOutput::Info, t!("view.dashboard.health.operational")),
            );
        }
        let engine = profile.label().to_string();
        let headline = if profile.abilities().sessions {
            t!("view.dashboard.health.none")
        } else {
            t!("view.dashboard.health.serverless", engine = &engine)
        };
        let mut tile = TileOutput::new(TileKeyOutput::Health, TileStatusOutput::Unavailable, headline);
        tile.detail = Some(match input.missing_note {
            Some(note) => note,
            None if !profile.abilities().sessions => t!("view.dashboard.health.serverless_detail", engine = &engine),
            None => t!("view.dashboard.health.scan_again"),
        });
        return tile;
    };
    let mut signals: Vec<&Signal> = raw_signals.iter().collect();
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
        TileStatusOutput::Bad
    } else if watch > 0 {
        TileStatusOutput::Watch
    } else if graded > 0 {
        TileStatusOutput::Good
    } else {
        TileStatusOutput::Info
    };
    let mut takeaway = match signals.first().filter(|s| matches!(s.status, SignalStatus::Bad | SignalStatus::Watch)) {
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
    let mut items: Vec<TileItemOutput> = Vec::new();
    // An old open transaction holds back cleanup on every engine; it earns a row of its own.
    if let Some(tx) = input.oldest_transaction.as_ref() {
        let tx_status =
            input.held_cleanup_finding.as_ref().map(|f| severity_status(f.severity)).unwrap_or(TileStatusOutput::Info);
        let mut item = TileItemOutput::new(
            ItemKindOutput::Signal,
            signal_id::OLDEST_TRANSACTION,
            t!("view.dashboard.health.oldest_transaction"),
        );
        let open = format::duration(tx.seconds * 1000.0);
        item.value = Some(match tx.state_words.as_deref() {
            Some(state) => t!("view.dashboard.health.oldest_transaction_state", duration = open, state = state),
            None => open,
        });
        item.status = Some(tx_status);
        if let Some(assessed) = &input.held_cleanup_finding
            && tx_status >= TileStatusOutput::Watch
            && status < tx_status
        {
            status = tx_status;
            takeaway = format!("{}.", assessed.title.trim_end_matches('.'));
        }
        items.push(item);
    }
    items.extend(signals.iter().take(8).map(|s| {
        let mut item = TileItemOutput::new(ItemKindOutput::Signal, s.key.clone(), s.label.clone());
        item.value = Some(signal_value(s));
        item.status = Some(signal_status(s.status));
        item
    }));
    let mut tile = TileOutput::new(TileKeyOutput::Health, status, takeaway);
    let more = (bad + watch).saturating_sub(1);
    tile.detail = if more > 0 {
        Some(t!("view.dashboard.health.more", n = more, count = more.to_string()))
    } else {
        Some(t!("view.dashboard.health.periods"))
    };
    let healthy = graded - bad - watch;
    tile.metrics = vec![
        TileMetricOutput::measured(
            "bad",
            catalog_key!("view.dashboard.health.metric.bad"),
            Some(bad as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "watch",
            catalog_key!("view.dashboard.health.metric.watch"),
            Some(watch as f64),
            MetricFormat::Integer,
        ),
        TileMetricOutput::measured(
            "healthy",
            catalog_key!("view.dashboard.health.metric.healthy"),
            Some(healthy as f64),
            MetricFormat::Integer,
        ),
    ];
    tile.items = items;
    attach_operational(input.operational_findings, tile)
}

pub fn attach_operational(findings: &[OperationalHealthFinding<'_>], mut tile: TileOutput) -> TileOutput {
    for f in findings.iter().take(3) {
        let status = if f.actionable { severity_status(f.severity) } else { TileStatusOutput::Info };
        if status >= TileStatusOutput::Watch && status > tile.status {
            tile.status = status;
            tile.takeaway = f.title.to_string();
        }
        let mut item = TileItemOutput::new(ItemKindOutput::Finding, f.id, f.title);
        item.finding_id = Some(f.id.to_string());
        item.status = Some(status);
        tile.items.push(item);
    }
    tile
}
