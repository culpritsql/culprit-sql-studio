//! A source-owned proof may honestly lack runtime values. Its canonical XML preserves attribute presence
//! after value redaction; STATISTICS XML from another acquisition never fills those absent attributes.

use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;

use culprit_core::telemetry::*;
use culprit_model::plan::DefinitionPayload;
use culprit_model::plan::facts::{PlanParameterComparison, PlanParameterValueState};
use culprit_portable_roster::BuiltinPlan as Plan;

pub(super) fn assert_own_metadata(definition: &MssqlRetainedPlanDefinition, plan: &Plan) {
    let roster = culprit_portable_roster::builtin_roster();
    let context = plan.facts().parameter_context.as_ref().expect("retained source parameter context");
    assert!(context.is_valid());
    assert_eq!(context, &definition.parameter_context_proof.as_ref().unwrap().context);
    let DefinitionPayload::Available { text: xml, .. } = &definition.batch_plan.payload else {
        panic!("canonical retained XML")
    };
    culprit_mssql_portable::plan::xml::read(xml, |document| {
        let document = document.unwrap();
        let statement =
            culprit_mssql_portable::plan::select_native_statement(&document, definition.context.query_hash.as_deref())
                .unwrap();
        let query_plan = culprit_mssql_portable::plan::query_plan_of(statement).unwrap();
        let lists = query_plan
            .children()
            .filter(|node| node.is_element() && node.tag_name().name() == "ParameterList")
            .collect::<Vec<_>>();
        let [list] = lists.as_slice() else { panic!("one selected retained parameter list") };
        let native = list
            .children()
            .filter(|node| node.is_element() && node.tag_name().name() == "ColumnReference")
            .collect::<Vec<_>>();
        assert_eq!(native.len(), context.parameters.len());
        for (native, parameter) in native.iter().zip(&context.parameters) {
            assert_eq!(native.attribute("Column"), parameter.name.as_deref());
            assert_eq!(native.attribute("ParameterDataType"), parameter.data_type.as_deref());
            assert_eq!(
                native.attribute("ParameterCompiledValue").is_some(),
                parameter.compiled != PlanParameterValueState::NotRecorded,
                "compiled attribute presence belongs to this retained source"
            );
            assert_eq!(
                native.attribute("ParameterRuntimeValue").is_some(),
                parameter.runtime != PlanParameterValueState::NotRecorded,
                "runtime attribute presence belongs to this retained source"
            );
            if parameter.compiled != PlanParameterValueState::Recorded
                || parameter.runtime != PlanParameterValueState::Recorded
            {
                assert_eq!(parameter.comparison, PlanParameterComparison::Unavailable);
                assert_eq!(parameter.integer_values_equal, None);
            }
        }
    });
    if context.parameters.iter().all(|parameter| parameter.comparison == PlanParameterComparison::Unavailable) {
        assert!(
            !culprit_core::analysis::plan_presentation::insights_in(
                culprit_core::analysis::plan_presentation::PlanInput::from_view(
                    culprit_core::engines::PlanView::resolve(plan, &roster).unwrap()
                )
            )
            .unwrap()
            .items
            .iter()
            .any(|insight| insight.rule.as_str() == "parameter-context"),
            "missing source runtime values never become a difference finding"
        );
    }
}
