use super::*;
use crate::capture_fixtures::mssql_test_ext::ObservationBodyMssqlTestExt;
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_model::Counter;
use culprit_model::derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole as Role};
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_protocol::derived_diagnosis::participants::{DerivedActor, DerivedParticipantStatement as Statement};

use super::case_reading::{Ran, TakingPart, judged};
use crate::capture_fixtures::blocking::BlockingCase;
use crate::capture_fixtures::grant_output::GrantOutputCase;
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use culprit_evidence::analytical::evidence::EvidenceFamily;

#[tokio::test]
async fn exact_native_blocking_owner_is_established_while_its_current_sql_remains_separate_context() {
    for case in
        [BlockingCase::Matched, BlockingCase::IdleOwner, BlockingCase::RequestChanged, BlockingCase::RequestMissing]
    {
        let (source, records) = crate::capture_fixtures::blocking::blocking_evidence(case);
        let fixture = Fixture::new(source, records).await;
        let captured = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        let original = captured.verified_original().unwrap();
        let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
        assert_eq!(judged(&explanation).verdict.status, DerivedAttributionStatus::ActorOnly, "{case:?}");
        let head = explanation.only(Role::HeadBlocker);
        assert_eq!(head.session_id().as_deref(), Some("43"));
        assert!(explanation.blames_no_statement(), "current/last SQL never becomes the statement that took the lock");
        let runs = head.statements.iter().any(|known| matches!(known, Statement::Current { .. }));
        assert_eq!(runs, case != BlockingCase::IdleOwner, "{case:?}");
        assert!(!explanation.limitations.is_empty());
    }
}
#[tokio::test]
async fn victim_only_unknown_owner_zero_transaction_or_unverified_original_never_establishes_a_culprit() {
    for case in [
        BlockingCase::HiddenOwner,
        BlockingCase::PreparedOwner,
        BlockingCase::UnverifiedOriginal,
        BlockingCase::ParticipantGone,
        BlockingCase::Unavailable,
    ] {
        let (source, records) = crate::capture_fixtures::blocking::blocking_evidence(case);
        let fixture = Fixture::new(source, records).await;
        let captured = fixture.read_families(&[EvidenceFamily::ActivityObservations]).await;
        let original = captured.verified_original().unwrap();
        let explanation = explanations::blocking_in(&original, crate::fixture_admission::fixture_roster()).unwrap();
        // The server can say that some prepared transaction blocks. That names none of them.
        let is_known = |actor: &Option<DerivedActor>| actor.as_ref().is_some_and(DerivedActor::is_identified);
        assert!(explanation.with(Role::HeadBlocker).iter().all(|head| !is_known(&head.actor)), "{case:?}");
        assert_eq!(judged(&explanation).verdict.status, DerivedAttributionStatus::Unestablished, "{case:?}");
    }
}
#[tokio::test]
async fn native_reported_task_holder_survives_unavailable_sql_without_promoting_a_writer_or_changed_target() {
    for (case, expected) in [
        (PageTaskHolderCase::QualifiedBoth, 1),
        (PageTaskHolderCase::QualifiedOne, 1),
        (PageTaskHolderCase::DifferentHolders, 2),
        (PageTaskHolderCase::SqlUnavailable, 1),
        (PageTaskHolderCase::OversizedSql, 1),
        (PageTaskHolderCase::TaskOnly, 0),
        (PageTaskHolderCase::OtherDatabase, 0),
        (PageTaskHolderCase::ChangedRequest, 0),
        (PageTaskHolderCase::ChangedPage, 0),
        (PageTaskHolderCase::Ambiguous, 0),
    ] {
        let (source, records) = crate::capture_fixtures::page_task_holders::page_task_holder_evidence(case);
        let fixture = Fixture::new(source, records).await;
        let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let original = captured.verified_original().unwrap();
        // Each of the two looks names whom it found. The case joins them.
        let case_of_both =
            judged(&crate::checks_synthesis::test_support::mssql_explanations::holders(&original, 0).unwrap());
        let holders = case_of_both.with(Role::Holder);
        assert_eq!(holders.len(), expected, "{case:?}");
        assert!(holders.iter().all(|holder| matches!(holder.actor, Some(DerivedActor::Activity(_)))));
        assert!(!case_of_both.explanation.limitations.is_empty());
    }
}
#[tokio::test]
async fn canonical_same_resource_reservation_is_an_explicit_contributor_and_unrelated_mars_peer_is_withheld() {
    for (case, expected) in [
        (GrantOutputCase::Qualified, 1),
        (GrantOutputCase::SqlUnavailable, 1),
        (GrantOutputCase::SharedLoginEstablished, 1),
        (GrantOutputCase::NegativeMarsPeer, 0),
        (GrantOutputCase::MissingStatementIdentity, 0),
        (GrantOutputCase::MissingResource, 0),
        (GrantOutputCase::UnknownOwner, 0),
    ] {
        let (source, records) = crate::capture_fixtures::grant_output::grant_output_evidence(case);
        let fixture = Fixture::new(source, records).await;
        let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let original = captured.verified_original().unwrap();
        let waiter = original
            .records()
            .iter()
            .position(|record| {
                matches!(&record.row().record,
            TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::ExecutionGrant(grant))), .. })
            if grant.state == ExecutionGrantState::Waiting)
            })
            .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let explanation = crate::checks_synthesis::test_support::mssql_explanations::request_memory(
            &original,
            waiter,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        let contributors = explanation.with(Role::Contributor);
        assert_eq!(contributors.len(), expected, "{case:?}");
        for contributor in contributors {
            assert!(!contributor.is_responsible(), "a reservation is no proof that its statement made others wait");
            let Some(DerivedActor::Activity(actor)) = &contributor.actor else { panic!("an authenticated request") };
            let [seen] = contributor.sightings.as_slice() else { panic!("one contributing reservation") };
            let receipt = &seen.evidence;
            assert_ne!(receipt, &original.reference(waiter).unwrap());
            let position = original.records().iter().position(|row| row.row_ordinal() == receipt.row_ordinal).unwrap();
            assert_eq!(receipt, &original.reference(position).unwrap());
            let point = original.records()[position].row().record.operational().unwrap();
            let grant = point.body.execution_grant().unwrap();
            assert_eq!(actor, &grant.request.as_ref().unwrap().key);
        }
        assert!(!explanation.limitations.is_empty());
    }
}

#[tokio::test]
async fn an_unresolved_grant_statement_keeps_the_same_reservation_actor_without_publishing_its_sql() {
    use crate::capture_fixtures::MssqlFact;
    use culprit_core::{Observation, ObservationBody, facts::EngineFact};
    use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
    for (relationship, granted) in [
        (GrantStatementRelationship::ObservedCurrentStatement, Some("9007199254740993")),
        (GrantStatementRelationship::Unresolved, Some("9007199254740993")),
        (GrantStatementRelationship::ObservedCurrentStatement, Some("0")),
        (GrantStatementRelationship::ObservedCurrentStatement, None),
    ] {
        let (source, mut records) =
            crate::capture_fixtures::grant_output::grant_output_evidence(GrantOutputCase::Qualified);
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(holder))),
            ..
        }) = &mut records[0]
        else {
            panic!("grant owner")
        };
        assert_eq!(holder.state, ExecutionGrantState::Granted);
        let sql = holder.request.as_ref().unwrap().statement.clone();
        assert!(sql.is_available());
        holder.statement_relationship = relationship;
        holder.granted_kibibytes = granted.and_then(Counter::from_native_decimal);
        if granted.is_none() {
            holder.native_null_columns.push("granted_memory_kb".into());
        }
        assert!(holder.is_valid());
        let fixture = Fixture::new(source, records).await;
        let captured = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let original = captured.verified_original().unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let explanation = crate::checks_synthesis::test_support::mssql_explanations::request_memory(
            &original,
            1,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        let receipt = original.reference(0).unwrap();
        if matches!(granted, Some("0") | None) {
            assert!(explanation.participants.is_empty(), "{granted:?}");
            continue;
        }
        let contributor = explanation.only(Role::Contributor);
        let [seen] = contributor.sightings.as_slice() else { panic!("one reservation") };
        assert_eq!(seen.evidence, receipt);
        match relationship {
            GrantStatementRelationship::ObservedCurrentStatement => {
                assert!(contributor.is_supported());
                assert_eq!(contributor.sql(), Some(&sql));
            }
            GrantStatementRelationship::Unresolved => assert!(explanation.blames_no_statement()),
        }
    }
}
