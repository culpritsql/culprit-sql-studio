//! Native dashboard observations keep their own resource populations and window.

use crate::DocdbRead;
use culprit_model::{
    SourceOutcome, catalog_key,
    coverage::source_problem,
    format,
    reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus},
    t,
};
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

const MAX_PRESENTED_TERMINATIONS: usize = 4;

pub fn nodes(resources: Option<&NodeResources>, sources: &[SourceOutcome]) -> Option<Tile> {
    let Some(resources) = resources else {
        let reason = source_problem(sources, &[DocdbRead::NodeResources.source().name])?;
        let mut tile =
            Tile::new(TileKey::Health, TileStatus::Unavailable, t!("view.dashboard.health.nodes_unavailable"));
        tile.detail = Some(reason);
        return Some(tile);
    };
    let available = resources.nodes.iter().filter(|node| node.available).count();
    let (status, headline) = if available > 0 {
        (
            TileStatus::Info,
            t!("view.dashboard.health.nodes", n = available, count = format::digits(available.to_string())),
        )
    } else {
        (TileStatus::Unavailable, t!("view.dashboard.health.no_nodes"))
    };
    let mut detail = vec![t!(
        "view.dashboard.health.nodes_observed",
        source = &resources.source,
        from = format::moment(&resources.observed_from),
        until = format::moment(&resources.observed_until)
    )];
    if resources.partial {
        detail.push(t!("view.dashboard.partial_read"));
    }
    detail.push(t!("view.dashboard.health.nodes_scope"));
    let mut tile = Tile::new(TileKey::Health, status, headline);
    tile.detail = Some(detail.join(" "));
    tile.metrics = vec![
        TileMetric::measured(
            "available-nodes",
            catalog_key!("view.dashboard.health.metric.nodes_available"),
            Some(available as f64),
            MetricFormat::Integer,
        ),
        TileMetric::measured(
            "expected-nodes",
            catalog_key!("view.dashboard.health.metric.nodes_expected"),
            resources.nodes_expected.map(|n| n as f64),
            MetricFormat::IntegerOr(catalog_key!("view.dashboard.unknown")),
        ),
    ];
    Some(tile)
}

pub fn terminations(history: Option<&TerminationHistory>, sources: &[SourceOutcome]) -> Option<Tile> {
    let Some(history) = history else {
        let reason = source_problem(sources, &[DocdbRead::Terminations.source().name])?;
        let mut tile = Tile::new(
            TileKey::Failures,
            TileStatus::Unavailable,
            t!("view.dashboard.failures.terminations_unavailable"),
        );
        tile.detail = Some(reason);
        return Some(tile);
    };
    let count = history.events.len();
    let headline = if count == 0 {
        t!("view.dashboard.failures.terminations_none")
    } else {
        t!("view.dashboard.failures.terminations", n = count, count = format::digits(count.to_string()))
    };
    let mut detail = vec![t!(
        "view.dashboard.failures.terminations_period",
        source = &history.source,
        start = format::moment(&history.requested_start),
        end = format::moment(&history.requested_end),
        visibility = &history.visibility
    )];
    if history.partial {
        detail.push(t!("view.dashboard.partial_read"));
    }
    detail.push(t!("view.dashboard.failures.terminations_scope"));
    let mut tile = Tile::new(TileKey::Failures, TileStatus::Info, headline);
    tile.title = t!("view.dashboard.failures.terminations_title");
    tile.detail = Some(detail.join(" "));
    tile.metrics.push(TileMetric::measured(
        "records",
        catalog_key!("view.dashboard.failures.metric.retained"),
        Some(count as f64),
        MetricFormat::Integer,
    ));
    tile.items = history
        .events
        .iter()
        .take(MAX_PRESENTED_TERMINATIONS)
        .enumerate()
        .map(|(i, event)| {
            let mut item = TileItem::new(ItemKind::Signal, i.to_string(), event.reason.label()).named("event");
            item.value = Some(format::moment(&event.ended_at));
            item
        })
        .collect();
    Some(tile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{LocalizedText, SourceState, ids::SourceId, workload::CounterScope};
    use culprit_yugabyte_portable::reports::{QueryTermination, TerminationReason};

    fn unavailable(read: DocdbRead) -> SourceOutcome {
        SourceOutcome {
            source: SourceId::parse(read.source().name).unwrap(),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::engine("not collected")),
        }
    }

    #[test]
    fn unavailable_sources_remain_distinct_from_absent_or_partial_native_data() {
        let sources = [unavailable(DocdbRead::NodeResources)];
        assert!(terminations(None, &sources).is_none());
        assert!(nodes(None, &[]).is_none());
        let missing = nodes(None, &sources).unwrap();
        assert_eq!(missing.status, TileStatus::Unavailable);
        assert_eq!(missing.detail.as_deref(), Some("not collected"));
        assert!(missing.metrics.is_empty());
        let resources = NodeResources {
            source: LocalizedText::engine("resources"),
            observed_from: "2026-03-04T06:00:00Z".into(),
            observed_until: "2026-03-04T06:00:01Z".into(),
            nodes_expected: None,
            partial: true,
            notes: vec![],
            nodes: vec![],
        };
        let observed = nodes(Some(&resources), &[]).unwrap();
        assert_eq!(observed.status, TileStatus::Unavailable);
        assert_eq!(observed.metrics[0].value, Some(0.0));
        let expected = observed.metrics[1].public_measurement().unwrap();
        assert_eq!(expected.value, None);
        assert_eq!(expected.text, t!("view.dashboard.unknown"));
        assert!(observed.detail.unwrap().contains(&t!("view.dashboard.partial_read")));
    }

    #[test]
    fn an_empty_buffer_is_informational_and_truncation_preserves_the_full_native_count() {
        let missing = terminations(None, &[unavailable(DocdbRead::Terminations)]).unwrap();
        assert_eq!(missing.status, TileStatus::Unavailable);
        let mut history = TerminationHistory {
            source: LocalizedText::engine("terminations"),
            requested_start: "2026-03-04T06:00:00Z".into(),
            requested_end: "2026-03-04T06:01:00Z".into(),
            scope: CounterScope::Node,
            nodes: vec!["n1".into()],
            visibility: LocalizedText::engine("observed"),
            partial: false,
            notes: vec![],
            events: vec![],
        };
        let empty = terminations(Some(&history), &[]).unwrap();
        assert_eq!(empty.status, TileStatus::Info);
        assert_eq!(empty.metrics[0].value, Some(0.0));
        history.events = (0..5)
            .map(|index| QueryTermination {
                query_id: None,
                node: Some("n1".into()),
                started_at: None,
                ended_at: format!("2026-03-04T06:00:0{index}Z"),
                reason: TerminationReason::TempFileLimit,
            })
            .collect();
        let tile = terminations(Some(&history), &[]).unwrap();
        assert_eq!(tile.metrics[0].public_measurement().unwrap().value, Some(5.0));
        assert_eq!(tile.items.len(), 4);
        assert_eq!(tile.items[3].value.as_deref(), Some(history.events[3].ended_at.as_str()));
    }
}
