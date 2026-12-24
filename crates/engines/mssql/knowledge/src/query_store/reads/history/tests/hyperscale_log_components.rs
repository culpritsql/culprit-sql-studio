//! Pure driver tests for Hyperscale log components: wait classification, layout recheck and shutdown.
use culprit_protocol::ActivityWaitClass;

#[test]
fn only_native_log_rate_wait_types_are_classified_for_the_new_source_question() {
    for wait in [
        "LOG_RATE_GOVERNOR",
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ] {
        assert_eq!(
            crate::activity::waits::activity_wait_class(wait),
            Some(ActivityWaitClass::LogRateGovernance),
            "{wait}"
        );
    }
    for wait in ["WRITELOG", "PAGEIOLATCH_SH", "RBIO_RG_UNKNOWN", "LOG_RATE_GOVERNOR_FOREIGN"] {
        assert_eq!(crate::activity::waits::activity_wait_class(wait), None, "{wait}");
    }
}
