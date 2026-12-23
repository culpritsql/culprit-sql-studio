use super::*;
use crate::plan_cache::definitions::{MssqlRelationalInputBinding, MssqlRelationalInputProof};
use culprit_model::plan::facts::{RelationalInput, RelationalInputProvenance};
use culprit_protocol::NativeRecordIdentity;

fn observed(kinds: &[(RelationalInputKind, RelationalInputProvenance)]) -> RelationalInputSelection {
    let bindings = (1..).zip(kinds).map(|(node_id, &(kind, provenance))| MssqlRelationalInputBinding {
        node_id,
        input: RelationalInput { kind, provenance },
    });
    let plan = NativeRecordIdentity::Operational { source: "retained plan".into(), key: "plan".into() };
    RelationalInputSelection::Observed {
        observation: Box::new(crate::test_support::page_waits::reference(plan, 0)),
        input_proof: Some(Box::new(MssqlRelationalInputProof {
            source_scope: "scope".into(),
            input_sha256: "inputs".into(),
            bindings: bindings.collect(),
        })),
        retained_plan_available: true,
    }
}

#[test]
fn table_parameters_and_table_variables_are_counted_apart() {
    use RelationalInputKind::{LocalTableVariable, TableValuedFunction, TableValuedParameter};
    use RelationalInputProvenance::{NativeDeclaration, NativeParameterMetadata, NativePlan};
    let counted = |tvps: f64, variables: f64| {
        message!(
            "view.relational_input_question.inputs",
            tvps = MessageValue::Count(tvps),
            variables = MessageValue::Count(variables)
        )
    };
    let parameter = (TableValuedParameter, NativeParameterMetadata);
    let variable = (LocalTableVariable, NativeDeclaration);
    let function = (TableValuedFunction, NativePlan);
    assert_eq!(observed(&[parameter, variable, parameter, function, parameter]).description(), counted(3.0, 1.0));
    assert_eq!(observed(&[variable]).description(), counted(0.0, 1.0));
}

#[test]
fn a_parameter_without_its_native_proof_is_not_counted() {
    let unproven = (RelationalInputKind::TableValuedParameter, RelationalInputProvenance::Unresolved);
    let none = message!(
        "view.relational_input_question.inputs",
        tvps = MessageValue::Count(0.0),
        variables = MessageValue::Count(0.0)
    );
    assert_eq!(observed(&[unproven]).description(), none);
}
