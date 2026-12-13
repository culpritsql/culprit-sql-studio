//! Public fixture contracts shared by the provider tests and the native acceptance host.
//! The hosted actors and script controls additionally require the debug-only native test feature.

pub use crate::activity::page_targets::native_tests::fixture::IndexWindow;
pub use crate::activity::page_targets::native_tests::writers::workload::{CompletionCounts, Role as WriterRole};
pub use crate::relational_inputs::native_tests::psp::{
    PspAcceptanceHost, PspPopulations, PspVariant, run_psp_acceptance,
};
pub use crate::relational_inputs::native_tests::{
    Actor as ScalarActor, RecordedRun, native_insights, native_runtime_pair,
    scalar::{
        ParameterValues, assert_context,
        probe::{CacheExpectation, IndexCoverage, Probe as ScalarProbe},
    },
};
pub use crate::tables::{FullTextFixture, TableRetentionLayout, run_full_text_catalog};
pub use crate::test_support::OwnedSourceFixture;
pub use crate::test_support::full_scan::FullScanFixture;
pub use crate::test_support::idle_census::{
    CensusInstance, INSTANCE_DISCOVERY_QUERIES, IdleClients, IdleIdentity, discover_instance,
};

#[cfg(all(feature = "native-test-support", debug_assertions))]
mod hosted;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use hosted::*;

#[cfg(test)]
mod tests {
    use super::WriterRole;

    #[test]
    fn host_roles_round_trip_without_assigning_non_writers_to_the_target() {
        for (role, writes) in [
            (WriterRole::Marker, true),
            (WriterRole::Payload, true),
            (WriterRole::TargetReader, false),
            (WriterRole::UnrelatedReader, false),
            (WriterRole::OtherTarget, false),
        ] {
            let selected = WriterRole::from_application(role.application()).unwrap();
            assert_eq!(selected, role);
            assert_eq!(selected.is_target_writer(), writes);
        }
        assert_eq!(WriterRole::from_application("unknown-application"), None);
    }
}
