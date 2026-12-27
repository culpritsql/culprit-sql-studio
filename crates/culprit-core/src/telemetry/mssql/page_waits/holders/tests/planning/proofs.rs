//! Only the host says that something is proven. Each capture alone can fit, and still belong to another incident.
use super::{Result, Scenario};
use crate::{
    facts::{EngineFact, MssqlFact},
    telemetry::{
        ActivityFrameEvidence, ActivityObservation, CollectionDescription, DiagnosticSignal, EngineSignal,
        MssqlDiagnosticSignal, SourceObservation, TelemetryRecord, is_proven, plan_from_later_row,
    },
};
use culprit_model::{DatabaseIdentity, plan::digest};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, SourcePartition,
    diagnostic_revision::FocusPlan,
    own_focus::{BuildsOn, BuiltFrom, LaterRow, Provable, SelectionBasis},
};

/// Something of an engine that looks at each capture alone and compares nothing between them.
struct TwoCaptures {
    poll: DiagnosticCaptureRef,
    row: DiagnosticEvidenceRef,
}

impl BuildsOn for TwoCaptures {
    fn built_from(&self) -> Option<BuiltFrom<'_>> {
        Some(BuiltFrom { poll: self.poll.clone(), selection: SelectionBasis::LaterRow(&self.row) })
    }
}

impl Provable<CollectionDescription, ActivityObservation, EngineFact> for TwoCaptures {
    fn is_shown_by_poll(&self, poll: &ActivityFrameEvidence<'_>) -> Result<bool> {
        Ok(poll.belongs_to(&self.poll))
    }

    fn is_shown_by_row(&self, row: &LaterRow<'_, CollectionDescription, EngineFact>) -> bool {
        row.reference == &self.row
    }
}

fn later_row<'a>(
    scenario: &'a Scenario,
    record: &'a TelemetryRecord,
) -> LaterRow<'a, CollectionDescription, EngineFact> {
    LaterRow {
        source: &scenario.page_source,
        scope: scenario.page_source.own_scope().unwrap(),
        reference: &scenario.page_ref,
        fact: record.operational().unwrap().body.engine_fact().unwrap(),
    }
}

/// The same task of the same request waits for the same page a poll later. A read for that poll finds it again.
fn a_poll_later() -> Scenario {
    let mut later = Scenario::new();
    for reference in &mut later.refs {
        reference.manifest_sha256 = digest(b"the next poll").into();
    }
    later.rebind_page_as("the page after the next poll");
    later
}

fn signal(scenario: &Scenario) -> DiagnosticSignal {
    let (record, poll) = (scenario.page_record(), scenario.frame(true));
    match plan_from_later_row(&scenario.page_source, &record, &scenario.page_ref, &poll).unwrap() {
        FocusPlan::Ready(signal) => *signal,
        plan => panic!("the task waits for a page: {plan:?}"),
    }
}

/// The signal with its request from one incident, and its page from another.
fn mixed(request: &Scenario, page: &Scenario) -> DiagnosticSignal {
    let mut signal = signal(request);
    let DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { page: found, .. })) =
        &mut signal
    else {
        panic!("a task waits for a page")
    };
    **found = page.page_ref.clone();
    signal
}

#[test]
fn a_poll_and_a_page_of_two_incidents_prove_nothing_together() {
    let (first, second) = (Scenario::new(), a_poll_later());
    let (first_page, second_page) = (first.page_record(), second.page_record());
    let poll = first.frame(true);
    let of = |page: &Scenario| TwoCaptures { poll: first.refs[0].capture_ref(), row: page.page_ref.clone() };

    let own = of(&first);
    assert!(is_proven(&own, &poll, Some((&first.page_source, &first_page))).unwrap());
    let other = of(&second);
    assert!(other.is_shown_by_poll(&poll).unwrap(), "the poll fits");
    assert!(other.is_shown_by_row(&later_row(&second, &second_page)), "the page fits");
    assert!(!is_proven(&other, &poll, Some((&second.page_source, &second_page))).unwrap());

    assert!(is_proven(&signal(&first), &poll, Some((&first.page_source, &first_page))).unwrap());
    let signal = mixed(&first, &second);
    assert!(signal.is_shown_by_poll(&poll).unwrap());
    assert!(!is_proven(&signal, &poll, Some((&second.page_source, &second_page))).unwrap());
}

#[test]
fn a_page_of_another_server_or_replica_proves_nothing_about_a_poll() {
    let first = Scenario::new();
    let poll = first.frame(true);
    for elsewhere in ["server", "replica"] {
        let mut other = Scenario::new();
        match elsewhere {
            "server" => {
                let engine = culprit_portable_roster::engine_ids::MSSQL;
                let host = "another-server.invalid";
                other.page_source.target = DatabaseIdentity::server(engine, "sample", host, 1433, None).into();
            }
            _ => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.page_source.partition
                else {
                    panic!("one server of a group")
                };
                member.native.id = "another-replica".into();
            }
        }
        assert_ne!(
            (&other.page_source.target, &other.page_source.partition),
            (&first.source.target, &first.source.partition)
        );
        other.rebind_page_as("a page from elsewhere");
        let page = other.page_record();
        let signal = mixed(&first, &other);
        assert!(signal.is_shown_by_poll(&poll).unwrap(), "{elsewhere}: the poll fits");
        assert!(signal.is_shown_by_row(&later_row(&other, &page)), "{elsewhere}: the page fits");
        assert!(!is_proven(&signal, &poll, Some((&other.page_source, &page))).unwrap(), "{elsewhere}");
    }
}

/// A person can read the pages of a whole database. Nobody asked for a poll then, so the read names none.
#[test]
fn a_page_of_a_read_for_no_poll_still_has_to_fit() {
    let mut first = Scenario::new();
    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::PageWaitTargetsScope { original_activity, .. })),
        ..
    } = &mut first.page_source.observation
    else {
        panic!("a read of pages")
    };
    *original_activity = None;
    let page = first.page_record();
    let built = TwoCaptures { poll: first.refs[0].capture_ref(), row: first.page_ref.clone() };
    let poll = first.frame(true);
    assert!(is_proven(&built, &poll, Some((&first.page_source, &page))).unwrap());
    assert!(!is_proven(&built, &poll, None).unwrap(), "nobody loaded the page");
}
