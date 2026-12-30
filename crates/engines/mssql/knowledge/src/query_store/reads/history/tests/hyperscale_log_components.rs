//! Pure driver tests for Hyperscale log components: wait classification, layout recheck and shutdown.
use crate::activity::waits::{activity_wait_class, native_class};
use culprit_model::waits::WaitClass;
use culprit_protocol::ActivityWaitClass;

#[test]
fn every_wait_for_the_log_rate_opens_the_incident_and_no_other_wait() {
    for wait in [
        "LOG_RATE_GOVERNOR",
        "POOL_LOG_RATE_GOVERNOR",
        "INSTANCE_LOG_RATE_GOVERNOR",
        "HADR_THROTTLE_LOG_RATE_GOVERNOR",
        "LOG_RATE_GOVERNOR_FUTURE",
        "RBIO_RG_STORAGE",
        "RBIO_RG_REPLICA",
        "RBIO_RG_DESTAGE",
        "RBIO_RG_LOCALDESTAGE",
        "RBIO_RG_GEOREPLICA",
        "RBIO_RG_STORAGE_CHECKPOINT",
        "RBIO_RG_MIGRATION_TARGET",
    ] {
        assert_eq!(activity_wait_class(wait), Some(ActivityWaitClass::LogRateGovernance), "{wait}");
        assert_eq!(native_class(wait), Some(WaitClass::LogGovernance), "{wait}");
    }
    // Query Store counts the last two among the waits for replication.
    for wait in [
        "WRITELOG",
        "PAGEIOLATCH_SH",
        "RBIO_RG_UNKNOWN",
        "HADR_THROTTLE_LOG_RATE_SEND_RECV_QUEUE_SIZE",
        "HADR_THROTTLE_LOG_RATE_MISMATCHED_SLO",
    ] {
        assert_eq!(activity_wait_class(wait), None, "{wait}");
        assert_ne!(native_class(wait), Some(WaitClass::LogGovernance), "{wait}");
    }
}
