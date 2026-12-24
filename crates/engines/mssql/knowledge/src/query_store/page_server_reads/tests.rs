use super::PageServerProperty;
use culprit_mssql_portable::reports::page_reads::{PageServerReadAvailability, PageServerReadStatistics};

#[test]
fn available_native_null_and_zero_remain_distinct_from_unknown_and_not_applicable() {
    let mut value =
        PageServerReadStatistics { availability: PageServerReadAvailability::Available, ..Default::default() };
    assert!(value.is_valid() && !value.has_values());
    value.average_pages = Some(0.0);
    value.last_pages = Some("0".into());
    assert!(value.is_valid() && value.has_values());
    for availability in [
        PageServerReadAvailability::Unknown,
        PageServerReadAvailability::NotApplicable,
        PageServerReadAvailability::Unavailable,
    ] {
        value.availability = availability;
        assert!(!value.is_valid(), "sentinel values cannot become measured zero");
        value.average_pages = None;
        value.last_pages = None;
        assert!(value.is_valid());
        assert_eq!(
            PageServerReadAvailability::from_native_property(availability.native_property()),
            Some(availability)
        );
        value.last_pages = Some("0".into());
    }
}
