// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::cloud::{
    CloudLimitKind, CloudPoint, CloudProvider, CloudSeries, CloudSignals, CloudUnit, Rule, ThrottleEpisode,
    ThrottleKind, aws, episodes, gp2_baseline_iops, rds_cpu_baseline, rds_vcpus, sum_series, summarize,
};

use crate::events::{ChangeEvent, EventKind, EventSource};

/// The episodes as timeline events, so they line up with deploys, schema changes and query regressions.
pub fn signal_events(signals: &CloudSignals) -> Vec<ChangeEvent> {
    signals
        .episodes
        .iter()
        .map(|e| {
            ChangeEvent::new(EventKind::Throttle, EventSource::Cloud, e.kind_slug(), &e.start, e.title.clone())
                .until(&e.end)
                .detail(e.detail.clone())
                .object(signals.resource.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        CloudPoint, CloudProvider, CloudSeries, CloudSignals, CloudUnit, EventKind, Rule, ThrottleKind, episodes,
        signal_events, summarize,
    };

    #[test]
    fn cloud_episodes_convert_to_timeline_events() {
        let detail = |worst: f64, lasted: &str| format!("balance {worst} for {lasted}");
        let rule = Rule {
            metric: "CPUCreditBalance",
            kind: ThrottleKind::CpuCredits,
            threshold: 0.5,
            floor: true,
            min_points: 2,
            title: "CPU credits ran out",
            said: "CPU credits ran out",
            detail: &detail,
        };
        let points = [40.0, 0.0, 0.0, 1.0, 0.0, 30.0, 50.0, 0.0, 60.0]
            .iter()
            .enumerate()
            .map(|(i, v)| CloudPoint { at: format!("2026-10-11T12:{:02}:00Z", i * 5), value: *v })
            .collect();
        let s = CloudSeries::new("CPUCreditBalance", "CPU credits", CloudUnit::Credits, points);
        let found = episodes(&s, 300, &rule);
        let summary = summarize(&found, "last 24 hours");
        let events = signal_events(&CloudSignals {
            provider: CloudProvider::Aws,
            service: "Amazon RDS for PostgreSQL".into(),
            resource: "shop".into(),
            tier: None,
            start: "2026-10-11T12:00:00Z".into(),
            end: "2026-10-11T13:00:00Z".into(),
            period_seconds: 300,
            series: vec![s],
            episodes: found,
            summary,
            notes: vec![],
            fetched_at: "2026-10-11T13:00:00Z".into(),
        });
        assert_eq!(events[0].kind, EventKind::Throttle);
        assert_eq!(events[0].until.as_deref(), Some("2026-10-11T12:25:00Z"));
    }
}
