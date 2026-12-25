//! Exercise the saved incident query budget against the concrete host bindings.
use super::{DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::derived_diagnosis::DerivedCausalRoleKind;

#[cfg(test)]
mod tests {
    use super::{DerivedCausalRoleKind, DerivedIncidentQuery, DerivedQueryIdentity};
    use culprit_model::{
        LocalizedText,
        derived_diagnosis::DerivedCausalRole,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::{
        ActivityWaitOwner,
        derived_diagnosis::{MAX_DERIVED_QUERIES, MAX_DERIVED_SQL_BYTES},
        synthesis_output_budget::incident_queries::{limit_details, valid_saved_details},
    };

    fn query(id: usize, cause: bool) -> DerivedIncidentQuery {
        let query = DerivedIncidentQuery {
            identity: Some(DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session {
                id: format!("observed-actor-{id}"),
                generation: Some("observed-generation".into()),
            })),
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            causal_role: cause.then(|| DerivedCausalRole::new(DerivedCausalRoleKind::NativeBlockingOwner)),
            caller: None,
            evidence: vec![crate::test_support::captures::query_reference()],
        };
        assert!(query.is_valid());
        query
    }

    #[test]
    fn one_shared_budget_keeps_affected_and_native_causal_roles_before_concurrent_candidates() {
        let mut affected = vec![query(0, false)];
        let mut culprits = (1..5).map(|id| query(id, true)).collect::<Vec<_>>();
        let mut candidates = (5..50).map(|id| query(id, false)).collect::<Vec<_>>();
        let original_affected = affected.clone();
        let original_culprits = culprits.clone();
        let reason = limit_details(&mut affected, &mut culprits, &mut candidates).unwrap().unwrap();
        assert!(valid_saved_details(&affected, &culprits, &candidates));
        assert_eq!(affected, original_affected);
        assert!(original_culprits.iter().all(|query| culprits.contains(query)));
        assert_eq!(affected.len() + culprits.len() + candidates.len(), MAX_DERIVED_QUERIES);
        assert!(reason.render().contains("18"));
        assert!(affected.iter().chain(&candidates).all(|query| query.causal_role.is_none()));
    }

    #[test]
    fn a_very_long_statement_stays_in_its_original_and_costs_no_other_query_of_the_incident() {
        let sql = |bytes| DefinitionPayload::from_redacted_text("x".repeat(bytes));
        let query = |id, cause, bytes| DerivedIncidentQuery { sql: sql(bytes), ..query(id, cause) };
        let long = MAX_DERIVED_SQL_BYTES + 1;
        let mut affected = vec![query(0, false, long), query(1, false, MAX_DERIVED_SQL_BYTES)];
        let mut culprits = vec![query(2, true, long)];
        let mut candidates = vec![query(3, false, 8), query(4, false, long)];
        assert_eq!(limit_details(&mut affected, &mut culprits, &mut candidates).unwrap(), None);
        assert!(valid_saved_details(&affected, &culprits, &candidates));
        let kept = affected.iter().chain(&culprits).chain(&candidates).map(|query| query.sql.clone());
        let in_original = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
        let expected = [in_original.clone(), sql(MAX_DERIVED_SQL_BYTES), in_original.clone(), sql(8), in_original];
        assert!(kept.eq(expected));
    }

    #[test]
    fn a_large_victim_roster_keeps_one_supported_owner_or_candidate_instead_of_losing_attribution() {
        for established in [false, true] {
            let mut affected = (0..40).map(|id| query(id, false)).collect::<Vec<_>>();
            let mut culprits = if established { vec![query(100, true)] } else { vec![] };
            let mut candidates = vec![query(101, false)];
            assert!(limit_details(&mut affected, &mut culprits, &mut candidates).unwrap().is_some());
            assert_eq!(affected.len(), MAX_DERIVED_QUERIES - 1);
            assert_eq!(culprits.len(), usize::from(established));
            assert_eq!(candidates.len(), usize::from(!established));
        }
    }

    #[test]
    fn ordinary_output_and_exact_duplicates_keep_the_same_rows_without_an_omission_claim() {
        let mut affected = vec![query(0, false)];
        let mut culprits = vec![query(1, true)];
        let mut candidates = vec![query(2, false); 100];
        let expected = (affected.clone(), culprits.clone(), vec![candidates[0].clone()]);
        assert_eq!(limit_details(&mut affected, &mut culprits, &mut candidates).unwrap(), None);
        assert_eq!((affected, culprits, candidates), expected);
    }

    #[test]
    fn exact_boundary_keeps_the_first_occurrence_in_input_order_and_preserves_every_original() {
        let expected = (0..MAX_DERIVED_QUERIES).rev().map(|id| query(id, false)).collect::<Vec<_>>();
        let mut affected = expected.clone();
        affected.insert(3, expected[1].clone());
        affected.push(expected[2].clone());
        assert!(!valid_saved_details(&affected, &[], &[]));
        assert!(limit_details(&mut affected, &mut vec![], &mut vec![]).unwrap().is_none());
        assert_eq!(affected, expected);
        assert!(valid_saved_details(&affected, &[], &[]));
    }

    #[test]
    fn a_shared_activitys_database_label_does_not_change_its_native_identity_or_the_retained_label() {
        use culprit_model::{ActivityKey, NativeActivityIdentity, SharedResourceKind};
        let mut detail = query(1, false);
        detail.identity = Some(DerivedQueryIdentity::SharedActivity {
            member_id: culprit_model::plan::digest(b"observed-member"),
            member_kind: SharedResourceKind::Instance,
            actor: ActivityKey {
                session: NativeActivityIdentity { id: "42".into(), generation: "session".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "request".into() }),
                transaction: None,
            },
            statement: None,
            database: Some("reported database".into()),
        });
        assert!(detail.is_valid());
        let Some(DerivedQueryIdentity::SharedActivity { database, .. }) = detail.native_identity() else {
            panic!("expected shared activity")
        };
        assert_eq!(database, None);
        let Some(DerivedQueryIdentity::SharedActivity { database, .. }) = detail.identity else {
            panic!("expected original shared activity")
        };
        assert_eq!(database.as_deref(), Some("reported database"));
    }

    #[test]
    fn overflow_selection_is_independent_of_roster_order_and_localized_causal_wording() {
        let affected = vec![query(0, false)];
        let culprits = vec![query(100, true)];
        let candidates = (1..45).map(|id| query(id, false)).collect::<Vec<_>>();
        let mut first = (affected.clone(), culprits.clone(), candidates.clone());
        let mut second = (affected, culprits, candidates);
        second.2.reverse();
        second.1[0].causal_role.as_mut().unwrap().explanation = LocalizedText::engine("Localized role wording");
        limit_details(&mut first.0, &mut first.1, &mut first.2).unwrap();
        limit_details(&mut second.0, &mut second.1, &mut second.2).unwrap();
        assert_eq!(first.2, second.2);
        assert_eq!(first.1[0].identity, second.1[0].identity);
        assert_eq!(first.1[0].evidence, second.1[0].evidence);
        assert_eq!(first.1.len(), 1, "late supported cause is retained before concurrent candidates");
    }

    #[test]
    fn an_individually_valid_detail_in_the_wrong_role_cannot_hide_beyond_the_budget() {
        let misplaced = |cause| {
            let mut rows = (0..MAX_DERIVED_QUERIES).map(|id| query(id, cause)).collect::<Vec<_>>();
            // This actor is independently valid, but belongs to another group.
            rows.push(query(999, !cause));
            rows
        };
        let mut accepted = Vec::new();
        for (role, mut affected, mut culprits, mut candidates) in [
            ("affected", misplaced(false), vec![], vec![]),
            ("culprit", vec![], misplaced(true), vec![]),
            ("candidate", vec![], vec![], misplaced(false)),
        ] {
            let original = (affected.clone(), culprits.clone(), candidates.clone());
            if limit_details(&mut affected, &mut culprits, &mut candidates).is_ok() {
                accepted.push(role);
            }
            assert_eq!(original, (affected, culprits, candidates));
        }
        assert!(accepted.is_empty(), "accepted invalid query groups: {accepted:?}");
    }

    #[test]
    fn an_invalid_unselected_detail_is_still_refused_before_truncation() {
        let mut affected = vec![query(0, false)];
        let mut candidates = (1..45).map(|id| query(id, false)).collect::<Vec<_>>();
        candidates.last_mut().unwrap().evidence.clear();
        assert!(limit_details(&mut affected, &mut vec![], &mut candidates).is_err());
    }
}
