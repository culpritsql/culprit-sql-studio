//! The reports of one saved read of a group's member, from the capture that a host lends.

mod galera;
mod group_replication;

use super::*;
use crate::own_reports::captures::{Capture, Fact, Row, context, instance, redacted};
use culprit_model::StateSourceCoverage;
use culprit_protocol::saved_report::Kept;

impl Capture {
    fn report<Report: MemberReport>(&self, complete: bool) -> Result<Report> {
        self.read(if complete { Kept::Everything } else { Kept::Unproven }, explained)
    }
}

/// What the capture itself has to say before the report compares its rows.
fn refuses_what_only_a_capture_says<Report: MemberReport>(capture: &Capture) {
    assert!(capture.report::<Report>(true).is_ok());
    let named = Capture { source: "status", ..capture.clone() };
    assert!(named.report::<Report>(true).is_err(), "another read");
    let mut bare = capture.clone();
    bare.scope = Some(bare.rows[0].fact().clone());
    assert!(bare.report::<Report>(true).is_err(), "a row in the place of what the read recorded about itself");
}

/// Neither the text nor the JSON may show who was read by a native name, nor anything of the receipt.
fn withholds_native_names(shown: &str) {
    for private in ["original-process", "aaaaaaaa-", "bbbbbbbb-", "manifest_sha256", "qualifiers", "view-original"] {
        assert!(!shown.contains(private), "{private}: {shown}");
    }
}
