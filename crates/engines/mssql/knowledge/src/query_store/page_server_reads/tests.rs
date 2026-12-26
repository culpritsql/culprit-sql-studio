use super::{PageServerProperty, PageServers};
use culprit_model::NativeIdentity;
use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
};
use culprit_protocol::own_remote_reads::OwnRemoteReads as _;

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

#[test]
fn a_shared_summary_keeps_its_counts_without_the_name_of_the_row_and_an_invalid_one_is_withheld() {
    let mut summary = PageServerReadSummary::NativeFragment {
        native: Some(NativeIdentity::new("private-handle")),
        executions: "42".into(),
        statistics: Box::new(PageServerReadStatistics {
            availability: PageServerReadAvailability::Available,
            last_pages: Some("100".into()),
            ..Default::default()
        }),
    };
    assert!(PageServers::share(&mut summary));
    assert!(matches!(summary, PageServerReadSummary::NativeFragment { native: None, .. }));

    let mut invalid = PageServerReadSummary::NativeFragment {
        native: Some(NativeIdentity::new("")),
        executions: "42".into(),
        statistics: Box::new(PageServerReadStatistics::default()),
    };
    assert!(!PageServers::share(&mut invalid));
}
