//! The reports of one saved read of a group's member, from the capture that a host lends.

mod galera;
mod group_replication;

use super::*;
use culprit_model::{CaptureIdentity, Roster, SharedResourceIdentity, SourceContinuity, StateSourceCoverage};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef, NativeReadContext, ObservedSample, ObservedSourceId, SourcePartition,
    saved_report::{Kept, ReadBody, ReadRow},
};

type Fact = MysqlFact<(), (), ()>;

#[derive(Clone)]
struct Row {
    source: ObservedSourceId,
    key: String,
    fact: Fact,
}

/// A capture whose receipt a host has checked.
#[derive(Clone)]
struct Capture {
    context: NativeReadContext,
    source: &'static str,
    dataset: MysqlCaptureDataset,
    scope: Fact,
    sources: Vec<StateSourceCoverage>,
    records: u32,
    rows: Vec<Row>,
}

impl Capture {
    fn report<Report: MemberReport>(&self, complete: bool) -> Result<Report> {
        let capture = DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: "original".into(), revision: None },
            manifest_sha256: String::new().into(),
            source_scope_id: "original-process".into(),
        };
        let rows = self.rows.iter().map(|row| ReadRow {
            sample: ObservedSample::plain(&row.source, &row.key, MeasurementScope::Server),
            body: ReadBody::Own(&row.fact),
        });
        explained(&OwnRead {
            context: self.context.clone(),
            source: self.source,
            capture: &capture,
            dataset: DatasetFields::Native(self.dataset),
            continuity: &SourceContinuity::Unverified,
            scope: Some(&self.scope),
            sources: &self.sources,
            declared: &self.sources,
            records: self.records,
            rows: rows.collect(),
            kept: if complete { Kept::Everything } else { Kept::Unproven },
        })
    }
}

fn context(member: SharedResourceIdentity) -> NativeReadContext {
    NativeReadContext {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: None,
    }
}

/// What the capture itself has to say before the report compares its rows.
fn refuses_what_only_a_capture_says<Report: MemberReport>(capture: &Capture) {
    assert!(capture.report::<Report>(true).is_ok());
    let named = Capture { source: "status", ..capture.clone() };
    assert!(named.report::<Report>(true).is_err(), "another read");
    let bare = Capture { scope: capture.rows[0].fact.clone(), ..capture.clone() };
    assert!(bare.report::<Report>(true).is_err(), "a row in the place of what the read recorded about itself");
}

fn redacted() -> SqlDisclosure {
    let roster = Roster::new([&culprit_mysql_portable::PROFILE], &[&crate::ID]).unwrap();
    SqlDisclosure::redacted(roster.require(&crate::ID).unwrap())
}

/// Neither the text nor the JSON may show who was read by a native name, nor anything of the receipt.
fn withholds_native_names(shown: &str) {
    for private in ["original-process", "aaaaaaaa-", "bbbbbbbb-", "manifest_sha256", "qualifiers", "view-original"] {
        assert!(!shown.contains(private), "{private}: {shown}");
    }
}
