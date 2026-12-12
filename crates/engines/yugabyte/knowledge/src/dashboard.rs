//! Native dashboard observations keep their own resource populations and window.

use culprit_model::{
    LocalizedText, catalog_key,
    i18n::{self, CatalogKey},
    t,
};

pub const AVAILABLE_NODES: CatalogKey<'static> = catalog_key!("view.dashboard.health.metric.nodes_available");
pub const EXPECTED_NODES: CatalogKey<'static> = catalog_key!("view.dashboard.health.metric.nodes_expected");
pub const UNKNOWN_COUNT: CatalogKey<'static> = catalog_key!("view.dashboard.unknown");
pub const RETAINED_RECORDS: CatalogKey<'static> = catalog_key!("view.dashboard.failures.metric.retained");

pub struct NodeHealth {
    pub available: usize,
    pub headline: String,
    pub detail: String,
    pub available_label: String,
    pub expected_label: String,
    pub expected_display: String,
}

pub fn nodes(
    available: impl Iterator<Item = bool>,
    expected: Option<usize>,
    source: &LocalizedText,
    from: &str,
    until: &str,
    partial: bool,
) -> NodeHealth {
    let available = available.filter(|available| *available).count();
    let headline = if available > 0 {
        t!("view.dashboard.health.nodes", n = available, count = available.to_string())
    } else {
        t!("view.dashboard.health.no_nodes")
    };
    let mut detail = vec![t!("view.dashboard.health.nodes_observed", source = source, from = from, until = until)];
    if partial {
        detail.push(t!("view.dashboard.partial_read"));
    }
    detail.push(t!("view.dashboard.health.nodes_scope"));
    NodeHealth {
        available,
        headline,
        detail: detail.join(" "),
        available_label: i18n::t(AVAILABLE_NODES, &[]),
        expected_label: i18n::t(EXPECTED_NODES, &[]),
        expected_display: expected.map_or_else(|| i18n::t(UNKNOWN_COUNT, &[]), |count| count.to_string()),
    }
}

pub struct Terminations<'a> {
    pub source: &'a LocalizedText,
    pub start: &'a str,
    pub end: &'a str,
    pub visibility: &'a LocalizedText,
    pub partial: bool,
}

pub struct TerminationSummary {
    pub title: String,
    pub headline: String,
    pub counter_label: String,
    pub detail: String,
}

impl Terminations<'_> {
    pub fn summary(&self, count: usize) -> TerminationSummary {
        let headline = if count == 0 {
            t!("view.dashboard.failures.terminations_none")
        } else {
            t!("view.dashboard.failures.terminations", n = count, count = count.to_string())
        };
        let mut detail = vec![t!(
            "view.dashboard.failures.terminations_period",
            source = self.source,
            start = self.start,
            end = self.end,
            visibility = self.visibility
        )];
        if self.partial {
            detail.push(t!("view.dashboard.partial_read"));
        }
        detail.push(t!("view.dashboard.failures.terminations_scope"));
        TerminationSummary {
            title: t!("view.dashboard.failures.terminations_title"),
            headline,
            detail: detail.join(" "),
            counter_label: i18n::t(RETAINED_RECORDS, &[]),
        }
    }
}

pub fn visible_terminations<T>(events: &[T]) -> impl Iterator<Item = &T> {
    events.iter().take(4)
}
