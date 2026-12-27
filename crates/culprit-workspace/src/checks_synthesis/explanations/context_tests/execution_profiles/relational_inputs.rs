//! Real canonical EOF/receipt handles, the same synthesis entry and the same Gold projection; no source factory.

use super::*;
use crate::capture_fixtures::current_execution_profile::relational_work::{
    ExecutionRelationalCase as Case, behind_an_open_transaction, current_execution_profile_relational_fixture,
    current_execution_profile_relational_result,
};
use culprit_model::{derived_diagnosis::DerivedAttributionStatus, t};
async fn originals(case: Case, sequence: u64) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    captures_from_fixture(current_execution_profile_relational_fixture(case), sequence, false, |focus, execution| {
        current_execution_profile_relational_result(focus, execution, case)
    })
    .await
}
#[tokio::test]
async fn canonical_serial_tvp_work_stays_with_the_affected_request_and_its_client_and_conditional_action() {
    for (offset, case) in
        [Case::TableValuedParameter, Case::LocalTableVariable, Case::Spill, Case::Healthy].into_iter().enumerate()
    {
        let (basis, work, profile, history) = originals(case, 891001 + offset as u64 * 10).await;
        let result = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
        result.validate().unwrap();
        let incident = &result.incidents[0];
        is_the_profiled_request(incident, &basis, &profile);
        assert!(incident.others().is_empty() && incident.blames_no_statement());
        assert!(incident.claimed().contains("one observed serial scan"));
        assert!(
            incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.execution_profile.input.causality"))
        );
        // The original current-work report and the later profile answer each retain their own guidance.
        assert_eq!(
            incident.developer_action,
            format!(
                "{}\n\n{}",
                t!("view.current_request_work.mssql.investigate"),
                t!("view.execution_profile.input.action")
            )
        );
        assert_eq!(
            incident.verification,
            format!(
                "{}\n\n{}",
                t!("view.current_request_work.mssql.verify"),
                t!("view.execution_profile.input.verify")
            )
        );
        let roundtrip: DerivedDiagnosis = serde_json::from_slice(&serde_json::to_vec(&result).unwrap()).unwrap();
        assert_eq!(roundtrip, result);
    }
}

/// What a request has done and whom it waits for are two answers of one incident. Without a proof of what the idle
/// session had run, no statement is to blame, and the answer still names the session.
#[tokio::test]
async fn a_slow_request_behind_an_open_transaction_shows_its_work_and_who_blocks_it() {
    for (sequence, case) in [(891_201, Case::TableValuedParameter), (891_211, Case::Ended)] {
        let (fixture, idle) = behind_an_open_transaction(case);
        let slow = slow_request_beside(vec![idle], fixture, sequence).await;
        let result = |focus: &SourceReadFocus, execution: &SourceReadExecutionScope| {
            current_execution_profile_relational_result(focus, execution, case)
        };
        let (basis, work, profile, history) = answered(slow, sequence, false, result).await;
        let diagnosis = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
        diagnosis.validate().unwrap();
        let [incident] = diagnosis.incidents.as_slice() else { panic!("one incident") };
        assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly, "{case:?}");
        assert_eq!(incident.only(Role::HeadBlocker).session_id().as_deref(), Some("61"), "{case:?}");
        assert!(incident.others().len() == 1 && incident.blames_no_statement(), "{case:?}");
        if matches!(case, Case::Ended) {
            continue;
        }
        is_the_profiled_request(incident, &basis, &profile);
        assert!(incident.claimed().contains("one observed serial scan"));
        let causality = t!("view.execution_profile.input.causality");
        assert!(incident.entry.reasons.iter().any(|reason| reason == &causality));
        assert!(incident.developer_action.contains(&t!("view.execution_profile.input.action")));
        assert!(incident.verification.contains(&t!("view.execution_profile.input.verify")));
    }
}
#[tokio::test]
async fn unknown_kind_ended_reused_missing_and_incompatible_work_cannot_create_a_tvp_culprit_or_reconstruct_missing_originals()
 {
    for (offset, case) in [
        Case::UnknownKind,
        Case::RepeatedScan,
        Case::Parallel,
        Case::MissingCounts,
        Case::Limited,
        Case::Ended,
        Case::ReusedPlan,
        Case::MissingBody,
    ]
    .into_iter()
    .enumerate()
    {
        let (basis, work, profile, history) = originals(case, 891101 + offset as u64 * 10).await;
        let result = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
        result.validate().unwrap();
        let incident = &result.incidents[0];
        assert!(incident.others().is_empty());
        if matches!(case, Case::UnknownKind) {
            assert!(incident.claimed().contains("kind is unknown"));
            assert!(!incident.claimed().contains("to a table-valued parameter"));
        } else {
            assert!(!incident.claimed().contains("output exceeds"));
        }
        let missing = project(&[&history, &basis, &work], vec![]).unwrap();
        assert!(missing.incidents[0].others().is_empty());
        assert!(!missing.incidents[0].claimed().contains("one observed serial scan"));
    }
}

#[tokio::test]
async fn canonical_lightweight_output_reaches_same_gold_with_native_caller_and_repeatable_identity_without_cause() {
    let (basis, work, profile, history) = originals(Case::Lightweight, 998001).await;
    let captures = [&history, &basis, &work, &profile];
    let result = project(&captures, vec![]).unwrap();
    result.validate().unwrap();
    let incident = &result.incidents[0];
    is_the_profiled_request(incident, &basis, &profile);
    assert!(incident.others().is_empty() && incident.blames_no_statement());
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
    assert!(incident.claimed().contains(&t!(
        "view.execution_profile.input.output_so_far",
        operator_id = "0",
        rows = "512",
        estimate = "1"
    )));
    assert!(!incident.claimed().contains("one observed serial scan"));
    assert!(incident.developer_action.contains(&t!("view.execution_profile.input.action")));
    assert_eq!(project(&captures, vec![]).unwrap(), result);
}

#[tokio::test]
async fn partial_unknown_kind_and_foreign_profile_do_not_fill_missing_gold_execution_evidence_or_causes() {
    for (index, case) in [Case::LightweightUnknownKind, Case::LightweightLimited].into_iter().enumerate() {
        let (basis, work, profile, history) = originals(case, 998101 + index as u64 * 10).await;
        let result = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
        result.validate().unwrap();
        assert!(result.incidents[0].others().is_empty());
        let words = t!("view.execution_profile.input.output_so_far", operator_id = "0", rows = "512", estimate = "1");
        assert_eq!(result.incidents[0].claimed().contains(&words), matches!(case, Case::LightweightUnknownKind));
        let (_, _, foreign, _) = originals(Case::Lightweight, 998301 + index as u64 * 10).await;
        let unavailable = project(&[&history, &basis, &work, &foreign], vec![]).unwrap();
        unavailable.validate().unwrap();
        assert!(unavailable.incidents[0].others().is_empty());
        assert!(!unavailable.incidents[0].claimed().contains(&words));
    }
}
