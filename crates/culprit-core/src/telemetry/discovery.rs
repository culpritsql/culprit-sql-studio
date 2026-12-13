//! Discover native closed intervals before scheduling history captures. Metadata availability is not data continuity.

#[cfg(test)]
mod tests {
    use crate::telemetry::{CollectionRequest, CollectionSelection};
    use culprit_model::identity::DatabaseIdentity;
    use culprit_model::time::TelemetryInterval;
    use culprit_protocol::CollectionBudget;
    use culprit_protocol::collector_fleet::{
        IntervalDiscoveryPage, IntervalDiscoveryRequest, MAX_INTERVAL_DISCOVERY_ROWS,
    };

    #[test]
    fn metadata_discovery_can_span_a_week_without_weakening_the_capture_window_limit() {
        let mut discovery = request();
        discovery.from = "2026-11-03T08:00:00Z".into();
        discovery.validate().unwrap();
        let capture = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: CollectionSelection::QueryHistory {
                from: discovery.from.clone(),
                until: discovery.until.clone(),
            },
            budget: discovery.budget.clone(),
        };
        assert!(capture.validate().is_err());
        discovery.from = "2026-11-03T07:59:59Z".into();
        assert!(discovery.validate().is_err());
    }
    fn request() -> IntervalDiscoveryRequest {
        IntervalDiscoveryRequest {
            from: "2026-11-10T06:30:00Z".into(),
            until: "2026-11-10T08:00:00Z".into(),
            cursor: None,
            limit: 1,
            budget: CollectionBudget::default(),
        }
    }
    fn page() -> IntervalDiscoveryPage {
        IntervalDiscoveryPage {
            partition: culprit_protocol::SourcePartition::Target,
            database: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "db",
                "fixture.invalid",
                1433,
                None,
            ),
            source: crate::source_id::QUERY_STORE.into(),
            observed_at: "2026-11-10T08:01:00Z".into(),
            metadata_from: Some("2026-11-01T00:00:00Z".into()),
            intervals: vec![TelemetryInterval {
                native_id: "17".into(),
                from: "2026-11-10T06:00:00Z".into(),
                until: "2026-11-10T07:00:00Z".into(),
            }],
            next_cursor: None,
        }
    }
    #[test]
    fn an_overlapping_closed_native_interval_keeps_its_real_boundaries() {
        let request = request();
        assert!(request.validate().is_ok());
        assert!(page().matches_request(&request));
    }
    #[test]
    fn invalid_bounds_limits_and_cursors_are_rejected_before_reading() {
        let mut request = request();
        request.limit = 0;
        assert!(request.validate().is_err());
        request.limit = MAX_INTERVAL_DISCOVERY_ROWS + 1;
        assert!(request.validate().is_err());
        request.limit = 1;
        request.cursor = Some(String::new());
        assert!(request.validate().is_err());
        request.cursor = None;
        request.until = "2026-11-18T08:00:00Z".into();
        assert!(request.validate().is_err());
    }
    #[test]
    fn future_open_duplicate_out_of_window_and_unordered_intervals_never_schedule_work() {
        let mut request = request();
        request.limit = 2;
        for invalid in ["future", "empty", "outside", "duplicate", "order", "cursor"] {
            let mut page = page();
            match invalid {
                "future" => page.observed_at = "2026-11-10T06:59:00Z".into(),
                "empty" => page.intervals[0].until = page.intervals[0].from.clone(),
                "outside" => page.intervals[0].until = "2026-11-10T06:30:00Z".into(),
                "duplicate" => page.intervals.push(page.intervals[0].clone()),
                "order" => {
                    let mut later = page.intervals[0].clone();
                    later.native_id = "18".into();
                    later.from = "2026-11-10T07:00:00Z".into();
                    later.until = "2026-11-10T08:00:00Z".into();
                    page.intervals.insert(0, later);
                }
                "cursor" => page.next_cursor = Some("more".into()),
                _ => unreachable!(),
            }
            assert!(!page.matches_request(&request), "{invalid}");
        }
    }
}
