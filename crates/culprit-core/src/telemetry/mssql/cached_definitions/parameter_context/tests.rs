use super::{
    CollectionDescription, DatabaseIdentity, NativeIdentity, ObjectDefinitionFact, ObjectDefinitionRecord,
    PlanParameterContext, SharedResourceIdentity, SharedResourceKind, SnapshotDataset, SourceContinuity,
    SourceObservation, SourcePartition, StateSnapshotDescription, StateSourceCoverage, bind_retained_parameter_context,
    cached_definitions, digest, parameter_context_matches_source, plan_in, retained_tests,
};
use crate::plan_facts::PlanParameterIssue;
use crate::plan_facts::{
    PlanParameter, PlanParameterComparison, PlanParameterUse, PlanParameterUseKind, PlanParameterValueState,
};

fn source() -> CollectionDescription {
    CollectionDescription {
        target: crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "app", "private-native-endpoint", 1433, None)
            .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-native-machine"),
                native: NativeIdentity::new("private-native-member"),
            }),
            epoch: Some("private-native-epoch".into()),
        },
        source: "native-retained".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::RetainedPlans,
            observed_from: "2026-11-14T12:00:00Z".into(),
            observed_until: "2026-11-14T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed("native-cache".into(), 1, true)],
        }),
    }
}

fn context() -> PlanParameterContext {
    PlanParameterContext {
        retrieved_from_cache: None,
        parameters: vec![PlanParameter {
            integer_values_equal: None,
            name: Some("@customer".into()),
            data_type: Some("[private-native-database].[dbo].[CustomerType]".into()),
            compiled: PlanParameterValueState::Recorded,
            runtime: PlanParameterValueState::Recorded,
            comparison: PlanParameterComparison::DifferentRepresentation,
        }],
        uses: vec![PlanParameterUse { parameter_index: 0, node_id: 7, kind: PlanParameterUseKind::EqualitySeek }],
        issues: vec![],
    }
}

#[test]
fn original_safe_comparisons_bind_the_exact_native_statement_payload_and_source_before_redaction() {
    let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let source = source();
    let mut definition = super::super::retained_tests::retained();
    let redaction_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    definition.redact(redaction_roster.require(&crate::engine_ids::MSSQL).unwrap().spec());
    let proof = crate::telemetry::bind_retained_parameter_context(&source, &definition, context()).unwrap();
    assert!(parameter_context_matches_source(&proof, &source, &definition));
    assert_eq!(proof.context.parameters[0].data_type.as_deref(), Some("[dbo].[CustomerType]"));
    let encoded = serde_json::to_string(&proof).unwrap();
    assert!(!encoded.contains("private-native"));
    definition.parameter_context_proof = Some(proof.clone());
    assert!(definition.is_valid());
    for changed in ["generation", "sql-handle", "native-body", "redacted-body", "facts", "source"] {
        let mut definition = definition.clone();
        let mut source = source.clone();
        match changed {
            "generation" => definition.context.identity.plan_generation = "2".into(),
            "sql-handle" => definition.context.identity.sql_handle = "0x0400".into(),
            "native-body" => definition.batch_plan.native_sha256 = Some(digest(b"other original XML")),
            "redacted-body" => {
                definition.batch_plan.payload = crate::telemetry::plan_in(
                    "<ShowPlanXML/>",
                    crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).plan_policy(),
                )
            }
            "facts" => definition.parameter_context_proof.as_mut().unwrap().context.uses[0].node_id += 1,
            "source" => source.source = "another-source".into(),
            _ => unreachable!(),
        }
        assert!(
            !parameter_context_matches_source(
                definition.parameter_context_proof.as_ref().unwrap(),
                &source,
                &definition
            ),
            "{changed}"
        );
    }
    let mut later_acquisition = source;
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut later_acquisition.observation else {
        panic!()
    };
    snapshot.observed_until = "2026-11-14T12:00:02Z".into();
    assert!(
        parameter_context_matches_source(&proof, &later_acquisition, &definition),
        "content binding attests no execution clock; the authenticated capture retains its own acquisition bounds"
    );
}

#[test]
fn excessive_metadata_retains_an_explicit_gap_without_a_selected_parameter_subset() {
    let source = source();
    let definition = super::super::retained_tests::retained();
    let mut context = context();
    context.parameters = (0..crate::plan_facts::MAX_PLAN_PARAMETERS).map(|index| PlanParameter { integer_values_equal: None,
        name: Some(format!("@parameter_{index}")), data_type: Some("[dbo].[AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]".into()),
        ..context.parameters[0].clone()
    }).collect();
    let proof = crate::telemetry::bind_retained_parameter_context(&source, &definition, context).unwrap();
    assert!(proof.is_valid());
    assert!(proof.context.parameters.is_empty() && proof.context.uses.is_empty());
    assert_eq!(proof.context.issues, vec![PlanParameterIssue::MetadataLimit]);
    assert!(parameter_context_matches_source(&proof, &source, &definition));
}

#[test]
fn unsafe_original_metadata_cannot_gain_export_authority_by_being_masked_later() {
    let source = source();
    let mut definition = super::super::retained_tests::retained();
    let redaction_roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    definition.redact(redaction_roster.require(&crate::engine_ids::MSSQL).unwrap().spec());
    let mut proof = crate::telemetry::bind_retained_parameter_context(&source, &definition, context()).unwrap();
    proof.context.parameters[0].data_type = Some("[private-native-database].[dbo].[CustomerType]".into());
    proof.input_sha256 = input(&proof.source_scope, &definition, &proof.context).unwrap();
    assert!(!proof.is_valid(), "content equality cannot authorize unredacted metadata");
    definition.parameter_context_proof = Some(proof);
    assert!(!definition.is_valid());
    assert!(
        ObjectDefinitionRecord::new(
            "native-cache".into(),
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlRetainedPlan(
                Box::new(definition)
            )))
        )
        .is_err()
    );
}
