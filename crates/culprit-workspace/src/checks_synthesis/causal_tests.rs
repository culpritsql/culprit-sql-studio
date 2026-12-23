use super::*;
use crate::collected_evidence::RetainedEvidenceFixture as Fixture;
use culprit_model::Counter;
use culprit_model::derived_diagnosis::{DerivedAttributionStatus, DerivedCausalRoleKind};
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_protocol::ActivityWaitOwner;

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
        assert_eq!(explanation.attribution_status(), DerivedAttributionStatus::Established, "{case:?}");
        assert_eq!(explanation.culprits.len(), 1);
        let culprit = &explanation.culprits[0];
        assert_eq!(culprit.causal_role.as_ref().unwrap().kind, DerivedCausalRoleKind::NativeBlockingOwner);
        assert!(
            matches!(&culprit.identity, Some(DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session { id, .. })) if id == "43")
        );
        assert!(!culprit.sql.is_available(), "current/last SQL never becomes the statement that acquired the lock");
        assert!(culprit.is_valid());
        assert!(explanation.candidates.iter().all(|candidate| candidate.causal_role.is_none()));
        assert_eq!(explanation.candidates.len(), usize::from(case != BlockingCase::IdleOwner));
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
        assert!(explanation.culprits.is_empty(), "{case:?}");
        assert_ne!(explanation.attribution_status(), DerivedAttributionStatus::Established, "{case:?}");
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
        let explanation = explanations::mssql::holders(&original, 0).unwrap();
        assert_eq!(explanation.culprits.len(), expected, "{case:?}");
        for culprit in &explanation.culprits {
            assert_eq!(culprit.causal_role.as_ref().unwrap().kind, DerivedCausalRoleKind::NativeReportedTaskHolder);
            assert!(culprit.is_valid());
            assert!(!culprit.sql.is_available());
            assert!(matches!(culprit.identity, Some(DerivedQueryIdentity::Activity { statement: None, .. })));
        }
        assert!(!explanation.limitations.is_empty());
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
            TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExecutionGrant(grant))), .. })
            if grant.state == ExecutionGrantState::Waiting)
            })
            .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let explanation = explanations::mssql::request_memory(
            &original,
            waiter,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        assert_eq!(explanation.culprits.len(), expected, "{case:?}");
        for culprit in &explanation.culprits {
            assert_eq!(
                culprit.causal_role.as_ref().unwrap().kind,
                DerivedCausalRoleKind::AdmissionReservationContributor
            );
            assert!(culprit.is_valid());
            assert!(!culprit.sql.is_available());
            assert_ne!(culprit.evidence, vec![original.reference(waiter).unwrap()]);
            let Some(DerivedQueryIdentity::Activity { actor, statement: None }) = &culprit.identity else {
                panic!("a reservation contribution identifies an authenticated request, not the acquiring SQL")
            };
            let [receipt] = culprit.evidence.as_slice() else { panic!("one contributing reservation") };
            let position = original.records().iter().position(|row| row.row_ordinal() == receipt.row_ordinal).unwrap();
            assert_eq!(receipt, &original.reference(position).unwrap());
            let point = original.records()[position].row().record.operational().unwrap();
            let grant = point.body.execution_grant().unwrap();
            assert_eq!(actor, &grant.request.as_ref().unwrap().key);
        }
        assert!(explanation.candidates.iter().all(|query| query.causal_role.is_none()));
        assert!(!explanation.limitations.is_empty());
    }
}

#[tokio::test]
async fn an_unresolved_grant_statement_keeps_the_same_reservation_actor_without_publishing_its_sql() {
    use culprit_core::{
        Observation, ObservationBody,
        facts::{EngineFact, MssqlFact},
    };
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
        let explanation = explanations::mssql::request_memory(
            &original,
            1,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
            &roster,
        )
        .unwrap();
        let receipt = original.reference(0).unwrap();
        if matches!(granted, Some("0") | None) {
            assert!(explanation.culprits.is_empty());
            assert!(explanation.candidates.is_empty(), "{granted:?}");
            continue;
        }
        assert_eq!(explanation.culprits.len(), 1);
        let contributor = &explanation.culprits[0];
        assert_eq!(contributor.evidence.as_slice(), std::slice::from_ref(&receipt));
        assert_eq!(
            contributor.causal_role.as_ref().unwrap().kind,
            DerivedCausalRoleKind::AdmissionReservationContributor
        );
        assert!(!contributor.sql.is_available());
        match relationship {
            GrantStatementRelationship::ObservedCurrentStatement => {
                assert_eq!(explanation.candidates.len(), 1);
                assert_eq!(explanation.candidates[0].sql, sql);
                assert_eq!(explanation.candidates[0].evidence, [receipt]);
            }
            GrantStatementRelationship::Unresolved => assert!(explanation.candidates.is_empty()),
        }
    }
}
