#[cfg(test)]
mod tests {
    use crate::{resources::test_support::replace, value::Val};
    use culprit_model::{
        DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, plan::DefinitionPayload,
    };
    use culprit_mssql_knowledge::plan_capture::PlanInputOrigin;
    use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

    fn origin() -> NativeReadContext {
        NativeReadContext {
            target: CollectionTarget::Database(DatabaseIdentity::server(
                culprit_mssql_knowledge::ID,
                "shop",
                "fixture.invalid",
                1433,
                Some("logical-guid".into()),
            )),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_mssql_knowledge::ID,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("fixture-machine"),
                    native: NativeIdentity::new("native-instance"),
                }),
                epoch: Some("native-epoch".into()),
            },
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
            database_writable: Some(true),
        }
    }

    fn limits() -> crate::retained_definitions::Layout {
        crate::retained_definitions::Layout {
            maximum_bytes: 128 * 1024,
            maximum_statement_bytes: crate::actual::retained::MAX_STATEMENT_BYTES,
            database_setting: Some(true),
        }
    }

    #[test]
    fn selected_original_native_decode_retains_parameter_proof_and_redacts_private_values() {
        let row = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::tvp_row();
        let xml = crate::read::text(&row, "query_plan").unwrap().replace(
            "</QueryPlan>",
            r#"<ParameterList><ColumnReference Column="@private_parameter_name_canary" ParameterDataType="nvarchar(64)" ParameterCompiledValue="N'private-compiled-canary'" ParameterRuntimeValue="N'private-runtime-canary'"/></ParameterList></QueryPlan>"#,
        );
        let row = replace(
            &row,
            &[("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)), ("query_plan", Val::Text(xml))],
        );
        let context = origin();
        let read = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::original(
            &row,
            &limits(),
            Some(PlanInputOrigin::OriginalNative { read: Some(&context) }),
            crate::conn::standalone_owner(),
        )
        .unwrap();
        assert!(read.definition.batch_plan.payload.is_available());
        let evidence = read.evidence.expect("qualified native origin extracts parameter evidence");
        assert!(evidence.parameter_context.is_some());
        let encoded = serde_json::to_string(&read.definition).unwrap();
        for secret in ["private-compiled-canary", "private-runtime-canary"] {
            assert!(!encoded.contains(secret));
        }
        assert!(matches!(read.definition.batch_plan.payload, DefinitionPayload::Available { .. }));
    }

    #[test]
    fn missing_parameter_list_unmatched_query_hash_and_root_only_showplan_never_fabricate_parameter_proof() {
        let context = origin();
        let row = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::tvp_row();
        let base = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::original(
            &row,
            &limits(),
            Some(PlanInputOrigin::OriginalNative { read: Some(&context) }),
            crate::conn::standalone_owner(),
        )
        .unwrap();
        assert!(base.evidence.as_ref().is_none_or(|evidence| evidence.parameter_context.is_none()));

        let unmatched = replace(&row, &[("query_hash", Val::Text("0xFEDCBA9876543210".into()))]);
        let unmatched = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::original(
            &unmatched,
            &limits(),
            Some(PlanInputOrigin::OriginalNative { read: Some(&context) }),
            crate::conn::standalone_owner(),
        )
        .unwrap();
        assert!(unmatched.evidence.is_none());

        let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementType="SELECT" StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF"/></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let root_only = replace(
            &row,
            &[("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)), ("query_plan", Val::Text(xml.into()))],
        );
        let root_only = culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::original(
            &root_only,
            &limits(),
            Some(PlanInputOrigin::OriginalNative { read: Some(&context) }),
            crate::conn::standalone_owner(),
        )
        .unwrap();
        assert!(root_only.definition.batch_plan.payload.is_available());
        assert!(root_only.definition.parameter_context_proof.is_none());
        assert!(root_only.evidence.as_ref().is_none_or(|evidence| evidence.parameter_context.is_none()));
    }
}
