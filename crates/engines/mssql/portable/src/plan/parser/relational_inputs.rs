//! Classify only native facts that distinguish relational input kinds. Showplan's Object and ParameterList do not
//! distinguish a TVP from a typed local variable; `@` and ParameterDataType therefore never establish either kind.
//! Native schema: https://schemas.microsoft.com/sqlserver/2004/07/showplan/sql2019/showplanxml.xsd

use culprit_model::Result;
use culprit_model::plan::{
    PlanNode,
    plan_facts::{RelationalInput, RelationalInputKind as Kind, RelationalInputProvenance as Provenance},
};
use roxmltree::Node;
use std::collections::BTreeMap;

use super::{
    LocalName,
    statement_input::{ExpectedBindings, StatementInput, StatementOrigin},
};
mod bindings;

pub(super) fn from_operator(operator: Node<'_, '_>) -> Option<RelationalInput> {
    if operator.has_tag_name_local("TableValuedFunction") {
        return Some(RelationalInput { kind: Kind::TableValuedFunction, provenance: Provenance::NativePlan });
    }
    let object = super::child(operator, "Object")?;
    let name = object.attribute("Table").map(super::unbracket)?;
    if name.starts_with('@') {
        Some(RelationalInput { kind: Kind::Unknown, provenance: Provenance::Unresolved })
    } else if name.starts_with('#') {
        Some(if object.attribute("Database").map(super::unbracket).as_deref() == Some("tempdb") {
            RelationalInput { kind: Kind::TemporaryTable, provenance: Provenance::NativePlan }
        } else {
            RelationalInput { kind: Kind::Unknown, provenance: Provenance::Unresolved }
        })
    } else {
        None
    }
}

/// Bind the complete original relation inventory before assigning any variable kind. Native Object aliases and
/// NodeIds select the operator; neither a token elsewhere in SQL nor a detached display name establishes ownership.
pub(super) fn qualify(
    root: &mut PlanNode,
    statement: Node<'_, '_>,
    context: Option<&StatementInput<'_>>,
) -> Result<()> {
    let inputs = classify(statement, context)?;
    apply_inputs(root, &inputs);
    Ok(())
}

pub(super) fn classify(
    statement: Node<'_, '_>,
    context: Option<&StatementInput<'_>>,
) -> Result<BTreeMap<u32, RelationalInput>> {
    let (namespace, expected) = match context.map(|input| &input.origin) {
        Some(StatementOrigin::StoredRedacted { bindings: Some(expected) }) => {
            (bindings::Namespace::Retained, Some(expected))
        }
        Some(StatementOrigin::Original { namespace: Some(original) }) => {
            (bindings::Namespace::Original(original.database), None)
        }
        _ => (bindings::Namespace::Unknown, None),
    };
    let bound = direct_statement_scope(statement).then(|| bindings::parameters(statement, namespace)).flatten();
    let inputs: BTreeMap<_, _> = bound
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id, name)| {
            let local = local_declaration(statement, &name);
            let parameter = context.and_then(|context| context.module_parameter(statement, &name));
            match (local, parameter) {
                (Some(input), None) | (None, Some(input)) => Some((id, input)),
                _ => None,
            }
        })
        .collect();
    if let Some(expected) = expected {
        let matches = match expected {
            ExpectedBindings::Invalid => false,
            ExpectedBindings::Checked(expected) => {
                inputs.iter().map(|(&id, &input)| (id, input)).eq(expected.iter().copied())
            }
        };
        if !matches {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
    }
    Ok(inputs)
}

/// Only preceding declarations in the very same native statement list can qualify a local input. Declarations in
/// another batch, procedure, conditional branch or dynamic SQL are not in this scope.
fn local_declaration(statement: Node<'_, '_>, name: &str) -> Option<RelationalInput> {
    let scope = statement.parent().filter(|node| node.has_tag_name_local("Statements"))?;
    let declarations = scope
        .children()
        .filter(Node::is_element)
        .take_while(|node| *node != statement)
        .filter(|node| node.has_tag_name_local("StmtSimple"))
        .filter_map(|node| node.attribute("StatementText").and_then(crate::plan::sql::mssql_declared_table_variable))
        .filter(|declared| declared.as_str() == name)
        .count();
    (declarations == 1)
        .then_some(RelationalInput { kind: Kind::LocalTableVariable, provenance: Provenance::NativeDeclaration })
}

fn apply_inputs(node: &mut PlanNode, inputs: &BTreeMap<u32, RelationalInput>) {
    if matches!(node.kind, culprit_model::plan::NodeKind::Scan | culprit_model::plan::NodeKind::Seek)
        && node.facts.relational_input.is_some_and(|old| old.qualified_kind() == Kind::Unknown)
        && let Some(input) = inputs.get(&node.id)
    {
        node.facts.relational_input = Some(*input);
    }
    for child in &mut node.children {
        apply_inputs(child, inputs);
    }
}

pub(super) fn direct_statement_scope(statement: Node<'_, '_>) -> bool {
    let function_scope = |node: Node<'_, '_>| {
        matches!(
            node.tag_name().name(),
            "UDF" | "StoredProc" | "UserDefinedFunction" | "UserDefinedAggregate" | "TableValuedFunction"
        )
    };
    if statement.ancestors().filter(Node::is_element).any(|node| {
        !matches!(node.tag_name().name(), "StmtSimple" | "Statements" | "Batch" | "BatchSequence" | "ShowPlanXML")
    }) {
        return false;
    }
    !statement.descendants().filter(Node::is_element).any(|node| {
        function_scope(node)
            || node != statement
                && (node.has_tag_name_local("Statements") || node.tag_name().name().starts_with("Stmt"))
            || node.attribute("ContainsInlineScalarTsqlUdfs").is_some_and(|value| !matches!(value, "0" | "false"))
            || node.has_tag_name_local("InternalInfo")
                && node.descendants().any(|descendant| descendant.has_tag_name_local("RelOp"))
    })
}
