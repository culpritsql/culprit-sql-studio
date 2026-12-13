use crate::SnapshotDraft;
use culprit_model::plan::facts::{
    PlanParameter, PlanParameterComparison as Comparison, PlanParameterContext, PlanParameterValueState as State,
};
use culprit_plans::redact::redact_native_in;

fn with_parameter(name: &str, data_type: &str) -> culprit_portable_roster::BuiltinPlan {
    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut plan = snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    plan.facts_mut().parameter_context = Some(PlanParameterContext {
        retrieved_from_cache: None,
        parameters: vec![PlanParameter {
            integer_values_equal: None,
            name: Some(name.into()),
            data_type: Some(data_type.into()),
            compiled: State::Recorded,
            runtime: State::Recorded,
            comparison: Comparison::DifferentRepresentation,
        }],
        uses: vec![],
        issues: vec![],
    });
    plan
}

#[test]
fn parameter_context_requires_one_declared_parameter_before_retaining_a_comparison() {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for name in ["private_untrusted_name", "@@global", "@3bad", "@customer"] {
        let mut context = with_parameter(name, "int").facts().parameter_context.clone().unwrap();
        culprit_plans::redact::redact_parameter_context(&mut context, policy);
        let parameter = &context.parameters[0];
        if name == "@customer" {
            assert_eq!(parameter.name.as_deref(), Some(name));
            assert_eq!(parameter.comparison, Comparison::DifferentRepresentation);
        } else {
            assert_eq!(parameter.name, None);
            assert_eq!(parameter.comparison, Comparison::Unavailable);
        }
    }
}

const TYPES: &[(&str, &str)] = &[
    ("private_database_canary.dbo.CustomerType", "[dbo].[CustomerType]"),
    ("[private_database_canary].dbo.[CustomerType]", "[dbo].[CustomerType]"),
    ("\"private_database_canary\".\"dbo\".\"CustomerType\"", "[dbo].[CustomerType]"),
    ("private_database_canary . [dbo] . \"CustomerType\"", "[dbo].[CustomerType]"),
    ("[private_database_canary].[d.bo].[Customer.Type]", "[d.bo].[Customer.Type]"),
    ("nvarchar(4000)", "nvarchar(4000)"),
    ("decimal(12,2)", "decimal(12,2)"),
    ("varbinary(max)", "varbinary(max)"),
];

#[test]
fn typed_parameter_types_remove_every_supported_database_qualifier_without_losing_native_sizes() {
    let roster = culprit_portable_roster::builtin_roster();
    for (data_type, expected) in TYPES {
        let original = with_parameter("@customer", data_type);
        let view = crate::test_support::plan(&roster, &original);
        let portable = culprit_plans::redact::portable(culprit_plans::insights::PlanInput::for_policy(
            view.wire().portable(),
            view.policy(),
        ));
        let shared = crate::redact::redact_plan_in(view);
        assert_eq!(portable.facts.parameter_context, shared.facts().parameter_context, "{data_type}");
        let context = shared.facts().parameter_context.as_ref().unwrap();
        assert!(context.is_valid());
        assert_eq!(context.parameters[0].data_type.as_deref(), Some(*expected), "{data_type}");
        assert_eq!(context.parameters[0].comparison, Comparison::DifferentRepresentation);
        assert!(!serde_json::to_string(&shared).unwrap().contains("private_database_canary"));
        assert_eq!(
            serde_json::to_value(&shared).unwrap(),
            serde_json::to_value(crate::redact::redact_plan_in(crate::test_support::plan(&roster, &shared))).unwrap()
        );
        assert_eq!(
            original.facts().parameter_context.as_ref().unwrap().parameters[0].data_type.as_deref(),
            Some(*data_type)
        );
    }
}

#[test]
fn native_xml_and_typed_parameter_context_share_one_qualified_type_privacy_policy() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    for (data_type, expected) in TYPES {
        let xml = format!(
            r#"<ColumnReference Column="@customer" ParameterDataType='{data_type}' ParameterCompiledValue="(4)" ParameterRuntimeValue="(5)"/>"#
        );
        let shared = redact_native_in(&xml, mssql_plan_policy);
        assert!(!shared.contains("private_database_canary"), "{shared}");
        let retained =
            culprit_mssql_portable::plan::showplan::test_xml_attribute(&shared, "ColumnReference", "ParameterDataType")
                .unwrap();
        assert_eq!(retained, *expected);
        assert_eq!(redact_native_in(&shared, mssql_plan_policy), shared);
    }
}

#[test]
fn unresolved_private_type_syntax_is_explicitly_withheld_in_both_formats() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql_plan_policy =
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let mut types = [
        "private_database_canary..CustomerType",
        "[private_database_canary.dbo.CustomerType",
        "private_database_canary.dbo.CustomerType COLLATE other",
        "nvarchar(private_database_canary)",
        "dbo.[private_database_canary\u{202e}]",
    ]
    .map(str::to_owned)
    .to_vec();
    types.push(format!("private_database_canary.\"{}\".\"{}\"", "]".repeat(128), "]".repeat(128)));
    for data_type in types {
        let shared =
            crate::redact::redact_plan_in(crate::test_support::plan(&roster, &with_parameter("@customer", &data_type)));
        let context = shared.facts().parameter_context.as_ref().unwrap();
        assert!(context.is_valid());
        assert_eq!(context.parameters[0].data_type, None);
        let xml = format!(r#"<ColumnReference ParameterDataType='{data_type}'/>"#);
        let shared_xml = redact_native_in(&xml, mssql_plan_policy);
        assert!(!shared_xml.contains("private_database_canary"));
        let retained = culprit_mssql_portable::plan::showplan::test_xml_attribute(
            &shared_xml,
            "ColumnReference",
            "ParameterDataType",
        )
        .unwrap();
        assert_eq!(retained, "…");
        assert_eq!(redact_native_in(&shared_xml, mssql_plan_policy), shared_xml);
    }
}

fn sanitize_rejected_parameter(plan: &mut culprit_portable_roster::BuiltinPlan, roster: &culprit_model::Roster) {
    assert!(matches!(
        crate::engines::PlanView::resolve(plan, roster),
        Err(culprit_model::EngineRefusal::InvalidSource)
    ));
    // A malformed name cannot enter an admitted plan. The redaction leaf must still withhold it.
    let policy = crate::test_support::engine(roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy();
    let context = plan.facts_mut().parameter_context.as_mut().unwrap();
    culprit_plans::redact::redact_parameter_context(context, policy);
}

#[test]
fn filtering_an_unchanged_invalid_name_also_withdraws_its_comparison_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    for name in [Some("@invalid name".to_string()), None] {
        let mut original = with_parameter("@customer", "int");
        original.facts_mut().parameter_context.as_mut().unwrap().parameters[0].name = name;
        sanitize_rejected_parameter(&mut original, &roster);
        let shared = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &original));
        let context = shared.facts().parameter_context.as_ref().unwrap();
        assert_eq!(context.parameters[0].name, None);
        assert_eq!(context.parameters[0].comparison, Comparison::Unavailable);
        assert!(context.is_valid());
        assert_eq!(
            serde_json::to_value(&shared).unwrap(),
            serde_json::to_value(crate::redact::redact_plan_in(crate::test_support::plan(&roster, &shared))).unwrap()
        );
    }
}

#[test]
fn integer_equivalence_is_kept_only_with_unchanged_name_and_declaration_and_sharing_is_idempotent() {
    let roster = culprit_portable_roster::builtin_roster();
    for (name, data_type, kept) in [
        ("@customer", "int", true),
        ("@invalid name", "int", false),
        ("@customer", "private_database_canary.dbo.IntegerType", false),
        ("@customer", "int(private_canary)", false),
    ] {
        let mut original = with_parameter(name, data_type);
        let context = original.facts_mut().parameter_context.as_mut().unwrap();
        context.retrieved_from_cache = Some(true);
        context.parameters[0].integer_values_equal = Some(false);
        if name == "@invalid name" {
            sanitize_rejected_parameter(&mut original, &roster);
        }
        let shared = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &original));
        let context = shared.facts().parameter_context.as_ref().unwrap();
        assert!(context.is_valid());
        assert_eq!(context.parameters[0].integer_values_equal, kept.then_some(false));
        assert_eq!(
            context.retrieved_from_cache,
            Some(true),
            "the independent selected-statement verdict contains no literal"
        );
        assert_eq!(
            serde_json::to_value(&shared).unwrap(),
            serde_json::to_value(crate::redact::redact_plan_in(crate::test_support::plan(&roster, &shared))).unwrap()
        );
        assert!(!serde_json::to_string(&shared).unwrap().contains("private_database_canary"));
    }
}
