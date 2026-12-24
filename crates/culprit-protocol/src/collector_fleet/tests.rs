use crate::CollectionBudget;
use crate::collector_fleet::{IntervalDiscoveryRequest, MAX_INTERVAL_DISCOVERY_ROWS};

fn request() -> IntervalDiscoveryRequest {
    IntervalDiscoveryRequest {
        from: "2026-11-10T06:30:00Z".into(),
        until: "2026-11-10T08:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    }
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
