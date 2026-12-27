//! Actual canonical replay reaches the same typed report and Gold role adapter, without a provider.

use super::case_reading::{Claimed, Ran, TakingPart, judged};
use super::*;
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_model::blocking::{MetadataQueueIssue, MetadataQueueStatus};
use culprit_model::{
    CaptureIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole as Role},
};
use culprit_protocol::{
    TelemetryStream,
    derived_diagnosis::participants::{
        DerivedParticipant, DerivedParticipantStatement as Statement, DerivedWaitBlocker,
    },
};

use crate::capture_fixtures::metadata_queue::MetadataQueueCase;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use std::collections::BTreeSet;

#[tokio::test]
async fn canonical_pending_gate_and_granted_holder_have_distinct_roles_sql_callers_and_original_refs() {
    for case in [MetadataQueueCase::Observed, MetadataQueueCase::MissingSql, MetadataQueueCase::IdleHolder] {
        let (source, records) = crate::capture_fixtures::metadata_queue::metadata_queue_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        crate::capture_fixtures::blocking::assert_blocking_capture(&capture, &source, &records);
        let original = capture.verified_original().unwrap();
        let report = crate::collected_resources::blocking_in(&capture, &culprit_portable_roster::builtin_roster())
            .unwrap()
            .report;
        assert_eq!(report.metadata_queue.evidence.status, MetadataQueueStatus::Observed);
        let proof = &report.metadata_queue.evidence.cascades[0];
        assert_eq!(proof.gatekeeper.session.id, "43");
        assert_eq!(proof.holders[0].actor.session.id, "44");
        assert_eq!(proof.affected[0].actor.session.id, "42");
        assert_eq!(proof.holders[0].granted_modes, ["AccessShareLock"]);
        assert_eq!(proof.requested_mode, "AccessExclusiveLock");
        let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
        gate_and_holder(&explanation, case != MetadataQueueCase::MissingSql);
        let holder = explanation.session("44");
        let runs = holder.statements.iter().any(|known| matches!(known, Statement::Current { .. }));
        assert_eq!(runs, case != MetadataQueueCase::IdleHolder);
        assert_eq!(
            explanation.victim_summary.as_ref().map(|message| message.render()).as_deref(),
            Some(report.metadata_queue.explanations[0].victim_summary.as_str())
        );
        assert_eq!(explanation.claimed(), report.metadata_queue.explanations[0].mechanism.as_str());
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}
/// Session 43 stands in line with its own request, so it made the others wait and isn't responsible. Session 44 holds the
/// lock, and nothing says which of its statements took it.
fn gate_and_holder(explanation: &explanations::Explanation, gate_has_text: bool) {
    let judged = judged(explanation);
    let taken = &judged.explanation.participants;
    let (gate, holder) = (taken.session("43"), taken.only(Role::Holder));
    let affected: BTreeSet<_> = taken.with(Role::Affected).into_iter().filter_map(Ran::session_id).collect();
    assert_eq!(affected, ["42", "43"].map(str::to_owned).into(), "who stands in front waits too");
    assert_eq!(holder.session_id().as_deref(), Some("44"));
    assert!(
        !holder.is_supported() && !holder.is_responsible(),
        "its current SQL isn't the statement that took the lock"
    );
    assert!(gate.client.is_some() && holder.client.is_some());
    assert!(gate.is(Role::IntermediateBlocker));
    let [Statement::InLine { statement, relations }] = gate.statements.as_slice() else {
        panic!("{:?}", gate.statements)
    };
    assert_eq!((statement.sql.is_available(), relations.len()), (gate_has_text, 1));
    assert_eq!(judged.verdict.status, DerivedAttributionStatus::ActorOnly);
    let headline = judged.verdict.headline.as_ref().unwrap().render();
    assert!(headline.starts_with("Session 44 kept "), "whoever has the lock comes first: {headline}");
    let held = taken.edges.iter().find(|edge| edge.waiter == gate.id() && edge.held_mode.is_some()).unwrap();
    assert_eq!(held.blocker, DerivedWaitBlocker::Participant { id: holder.id().into() });
    assert_eq!(held.evidence, [holder.sightings[0].evidence.clone()], "its own row stands with itself");
}

/// Whoever waited can only be responsible for something else that it had. An engine that is new here has to say whether its
/// server lists who stands behind whose request.
#[tokio::test]
async fn nobody_who_only_stood_in_line_is_responsible_on_any_engine() {
    use crate::capture_fixtures::mssql_metadata_queue::{MssqlMetadataQueueCase, mssql_metadata_queue_evidence};
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};
    let postgres = [MetadataQueueCase::Observed, MetadataQueueCase::MissingSql, MetadataQueueCase::IdleHolder];
    let mssql = [
        MssqlMetadataQueueCase::Observed,
        MssqlMetadataQueueCase::RunningHolder,
        MssqlMetadataQueueCase::MissingSql,
        MssqlMetadataQueueCase::NoLabel,
        MssqlMetadataQueueCase::CoexistingOwnerPoint,
    ];
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let queues: Vec<_> = match engine.id() {
            id if id == POSTGRES => {
                postgres.map(crate::capture_fixtures::metadata_queue::metadata_queue_evidence).into()
            }
            id if id == MSSQL => mssql.map(mssql_metadata_queue_evidence).into(),
            // These servers name whoever is in front of a request, or list the locks alone.
            id if [MYSQL, YUGABYTE, CLICKHOUSE, SQLITE].contains(&id) => Vec::new(),
            id => panic!("does {id} say who stands behind whose request?"),
        };
        for (source, records) in queues {
            let fixture = Fixture::new(source, records).await;
            let capture = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
            let original = capture.verified_original().unwrap();
            let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
            let judged = judged(&explanation);
            let taken = &judged.explanation.participants;
            let stood_in_line = |one: &&DerivedParticipant| {
                one.statements.iter().any(|known| matches!(known, Statement::InLine { .. }))
            };
            let in_line: Vec<_> = taken.entries.iter().filter(stood_in_line).filter_map(Ran::session_id).collect();
            assert_eq!(in_line, ["43"], "{}", engine.id());
            let waited = taken.entries.iter().filter(|one| one.sightings.iter().any(|seen| seen.waited == Some(true)));
            for one in waited {
                assert!(!one.is_responsible() && !one.is_supported(), "{}: {one:?}", engine.id());
            }
            let action = explanation.action.as_ref().unwrap().render();
            assert!(action.contains("Session 44 can end its transaction"), "{}: {action}", engine.id());
            assert!(action.contains("Or cancel the request of session 43"), "{}: {action}", engine.id());
        }
    }
}

#[tokio::test]
async fn labels_modes_parallel_groups_native_prefixes_and_reused_actors_cannot_manufacture_a_cascade() {
    use MetadataQueueCase::*;
    for case in [
        DifferentRelation,
        DifferentPoint,
        UnknownMode,
        MixedMode,
        ParallelGroup,
        OwnerPrefix,
        ReusedOwner,
        RequestChanged,
        PermissionLimited,
        UnverifiedOriginal,
        PreparedOwner,
        NoNativeDetails,
    ] {
        let (source, records) = crate::capture_fixtures::metadata_queue::metadata_queue_evidence(case);
        let fixture = Fixture::new(source, records).await;
        let capture = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        let report = crate::collected_resources::blocking_in(&capture, &culprit_portable_roster::builtin_roster())
            .unwrap()
            .report;
        assert_eq!(report.metadata_queue.evidence.status, MetadataQueueStatus::Unavailable, "{case:?}");
        assert!(report.metadata_queue.evidence.cascades.is_empty(), "{case:?}");
        assert!(!report.metadata_queue.evidence.issues.is_empty(), "{case:?}");
        let original = capture.verified_original().unwrap();
        let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
        assert!(explanation.victim_summary.is_none(), "{case:?}");
        assert!(explanation.with(Role::Holder).is_empty() && explanation.blames_no_statement(), "{case:?}");
        assert_eq!(capture.records().len(), 3, "raw original facts remain independently useful");
    }
}
#[tokio::test]
async fn missing_canonical_rows_keep_partial_queue_evidence_and_name_nobody() {
    let (source, records) =
        crate::capture_fixtures::metadata_queue::metadata_queue_evidence(MetadataQueueCase::Observed);
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::ActivityObservations);
    let capture = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    assert!(!capture.is_read_complete());
    let report =
        crate::collected_resources::blocking_in(&capture, &culprit_portable_roster::builtin_roster()).unwrap().report;
    assert!(report.metadata_queue.evidence.cascades.is_empty());
    assert!(report.metadata_queue.evidence.issues.contains(&MetadataQueueIssue::IncompleteRead));
    assert!(!report.read_complete);
    assert_eq!(report.observed_rows, 2);
    let partial = capture.verified_original().unwrap();
    let explanation = explanations::blocking_in(&partial, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(judged(&explanation).verdict.status, DerivedAttributionStatus::Unestablished);
    assert!(explanation.participants.is_empty());
    assert!(report.limitations.iter().all(|limit| explanation.limitations.contains(&limit.message())));
}

#[test]
fn native_lock_points_cannot_be_published_as_baseline_or_beyond_their_original_source_clock() {
    let (source, records) =
        crate::capture_fixtures::metadata_queue::metadata_queue_evidence(MetadataQueueCase::Observed);
    let capture = CaptureIdentity { observation_id: "native-lock-source-fit".into(), revision: None };
    assert!(ExportedRecord::new(&source, &capture, records[0].clone()).is_ok());
    let mut baseline = source.clone();
    baseline.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
    assert!(ExportedRecord::new(&baseline, &capture, records[0].clone()).is_err());
    let mut later = records[0].clone();
    let TelemetryRecord::Activity(point) = &mut later else { unreachable!() };
    let culprit_core::blocking::NativeLockEvidence::Postgres(native) =
        point.wait.as_mut().unwrap().resources.as_mut().unwrap()[0].native.as_deref_mut().unwrap()
    else {
        panic!("expected original PostgreSQL lock point")
    };
    native.observed_at = "2020-01-01T12:00:03Z".into();
    assert!(later.is_valid(), "the native row is shaped correctly but belongs outside this source clock");
    assert!(ExportedRecord::new(&source, &capture, later).is_err());
}

#[tokio::test]
async fn pg_cloud_standby_permission_and_single_object_lock_never_invent_escalation_or_healthy_absence() {
    // 1. Hot-standby / managed cloud read-replica scope preserves exact relation-lock queue actors when observed.
    let (mut standby_source, standby_records) =
        crate::capture_fixtures::metadata_queue::metadata_queue_evidence(MetadataQueueCase::Observed);
    if let SourceObservation::Activity {
        snapshot,
        header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
        ..
    } = &mut standby_source.observation
    {
        snapshot.database_writable = Some(false);
        result.focus.database_writable = Some(false);
    }
    let standby_fixture = Fixture::new(standby_source, standby_records).await;
    let standby_capture = standby_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let standby_report =
        crate::collected_resources::blocking_in(&standby_capture, &culprit_portable_roster::builtin_roster())
            .unwrap()
            .report;
    assert_eq!(standby_report.metadata_queue.evidence.status, MetadataQueueStatus::Observed);
    let standby_original = standby_capture.verified_original().unwrap();
    let standby_explanation =
        explanations::blocking_in(&standby_original, crate::fixture_admission::fixture_roster()).unwrap();
    gate_and_holder(&standby_explanation, true);
    assert!(!standby_explanation.claimed().to_ascii_lowercase().contains("escalat"));

    // 2. Direct two-actor relation lock without a pending AccessExclusive gatekeeper keeps MetadataQueueStatus::Unavailable
    // and names only the session that blocks.
    let (direct_source, direct_records) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    let direct_fixture = Fixture::new(direct_source, direct_records).await;
    let direct_capture = direct_fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
    let direct_report =
        crate::collected_resources::blocking_in(&direct_capture, &culprit_portable_roster::builtin_roster())
            .unwrap()
            .report;
    assert_eq!(direct_report.metadata_queue.evidence.status, MetadataQueueStatus::Unavailable);
    assert!(direct_report.metadata_queue.evidence.cascades.is_empty());
    let direct_original = direct_capture.verified_original().unwrap();
    let direct_explanation =
        explanations::blocking_in(&direct_original, crate::fixture_admission::fixture_roster()).unwrap();
    assert_eq!(direct_explanation.only(Role::HeadBlocker).session_id().as_deref(), Some("43"));
    assert!(direct_explanation.with(Role::Holder).is_empty() && direct_explanation.blames_no_statement());
}

mod mssql;
