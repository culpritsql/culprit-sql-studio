//! Tests for the original native decoder and the shared holder/custody assertions.
use culprit_core::{
    evidence::test_support::{
        page_holder::{NativeHolderEvidence, identity_receipt::*, validate_actual_points},
        require_readable_source, require_successful_reads,
    },
    telemetry::*,
};
use std::collections::BTreeMap;
#[path = "holders/acceptance/tests.rs"]
mod acceptance_tests;
#[path = "holders/identity_receipt/tests.rs"]
mod identity_tests;
#[path = "holders/test_support.rs"]
mod test_support;
