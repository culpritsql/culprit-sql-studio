//! Follows the same deadlock from read to read: each time it's an incident, and one finding says that it comes back.
use culprit_core::{DerivedFinding, telemetry::*};
use culprit_model::{
    Digest, NativeIdentity, Severity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    ledger::EarlierPages,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, EventHistoryDescription, SourcePartition};

use super::operational_tests::{
    RECORDED_AT, RetainedCaptureBuffer, after, complete_deadlock_history, diagnosed, display, policy,
    sample_deadlock_record,
};
use super::{case_reading::Claimed, repeated_wait_tests::keep};

/// A read of six minutes with the same deadlock, which happened at the 55th minute of this hour.
fn read_in(hour: u32) -> RetainedCaptureBuffer {
    read_from(hour, |_| ())
}

fn read_from(hour: u32, place: impl FnOnce(&mut CollectionDescription)) -> RetainedCaptureBuffer {
    let mut source = complete_deadlock_history("2020-01-01T11:56:00Z").source().clone();
    place(&mut source);
    source.continuity = SourceContinuity::Unverified;
    source.observation = SourceObservation::event_history(EventHistoryDescription {
        from: format!("2020-01-01T{hour:02}:50:00Z"),
        until: format!("2020-01-01T{hour:02}:56:00Z"),
        observed_at: format!("2020-01-01T{hour:02}:57:00Z"),
        retained_from: Some("2020-01-01T00:00:00Z".into()),
        history_complete: true,
        read_until: None,
        next: None,
        unavailable_error: None,
    });
    let TelemetryRecord::Deadlock(mut event) = sample_deadlock_record() else { panic!("a deadlock") };
    event.at = format!("2020-01-01T{hour:02}:55:00.000000000Z");
    event.position = Digest::sha256(event.at.as_bytes()).into_string();
    RetainedCaptureBuffer::new(source, &format!("deadlocks of {hour}"), vec![TelemetryRecord::Deadlock(event)])
}

/// What the check says about the read. The collector keeps its hour.
fn found(read: &RetainedCaptureBuffer, kept: &mut EarlierPages) -> Vec<DerivedFinding> {
    let original = read.projection();
    let (policy, originals, display) = (policy(), [&original], display());
    let replayed = policy.replay(&originals, RECORDED_AT, &display, vec![], after(kept)).unwrap();
    let (output, hours) = (replayed.diagnosis, replayed.hours);
    output.validate().unwrap();
    keep(kept, hours);
    output.findings.into_iter().filter(|row| row.finding.check == "deadlocks").collect()
}

/// The incident that the diagnosis of the read tells: its ID, and everything it says.
fn incident(read: &RetainedCaptureBuffer, kept: &EarlierPages) -> (String, String) {
    let original = read.projection();
    let diagnosis = diagnosed(&original);
    let diagnosis = diagnosis.projection();
    let (policy, originals, display) = (policy(), [&diagnosis, &original], display());
    let output = policy.replay(&originals, RECORDED_AT, &display, vec![], after(kept)).unwrap().diagnosis;
    output.validate().unwrap();
    let [incident] = output.incidents.as_slice() else { panic!("{} incidents", output.incidents.len()) };
    (incident.entry.episode_id.clone(), incident.claimed())
}

#[test]
fn each_deadlock_is_an_incident_and_the_third_of_a_day_is_one_finding_that_links_them() {
    let mut kept = EarlierPages::default();
    let reads = [8, 9, 11].map(read_in);
    let mut told = Vec::new();
    for (read, times) in reads.iter().zip([1, 2, 3]) {
        // The diagnosis can come before the check of the same read, and after it.
        let before = incident(read, &kept);
        let findings = found(read, &mut kept);
        assert_eq!(incident(read, &kept), before, "it says the same in either order");
        assert_eq!(findings.len(), usize::from(times == 3), "{times}");
        let (id, says) = before;
        assert_eq!(says.contains("The same deadlock happened"), times > 1, "{says}");
        let sentence = format!("The same deadlock happened at least {times} times in 24 hours, including this one.");
        assert_eq!(says.contains(&sentence), times > 1, "{says}");
        told.insert(0, Digest::parse(&id).unwrap());
        for DerivedFinding { finding, inputs, .. } in findings {
            assert_eq!(finding.facts.incidents, told, "the newest first");
            assert!(
                finding.title.contains('3') || finding.summary.contains('3'),
                "{}: {}",
                finding.title,
                finding.summary
            );
            assert_eq!(finding.severity, Severity::Medium);
            assert_eq!(inputs, [read.projection().reference(0).unwrap()]);
        }
    }

    // Whoever reads the same one again makes no fourth of it.
    let [again] = <[_; 1]>::try_from(found(&reads[2], &mut kept)).ok().unwrap();
    assert_eq!(again.finding.facts.incidents, told);
    assert!(!incident(&reads[0], &kept).1.contains("The same deadlock happened"), "it was the first one");
}

#[test]
fn a_deadlock_that_no_incident_tells_is_a_finding_the_first_time() {
    // A whole server that hides since when it runs. Its deadlocks are saved, and no incident can follow them.
    let member = SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-network"),
        native: NativeIdentity::new("db-host-1"),
    };
    let read = read_from(8, |source| {
        source.target = CollectionTarget::Shared(member.clone());
        source.partition = SourcePartition::InstanceLocal { member: Some(member), epoch: None };
    });
    assert_eq!(diagnostic_original_source_kind(read.source()), None);
    let [row] = <[_; 1]>::try_from(found(&read, &mut EarlierPages::default())).ok().unwrap();
    assert!(row.finding.facts.incidents.is_empty());
    assert_eq!(row.finding.severity, Severity::Low);
}
