//! Redacted SQL cannot declare a local. Only a recorded proof corroborated by the
//! original operator inventory and the surrounding statement list can restore it.

use super::super::statement_input::{ExpectedBindings, StatementInput};
use super::{LOCAL_DECLARATION, LocalName, Node, RelationalInput, bindings::Namespace, bound_parameters};
use culprit_model::{Result, error_detail::DeliveryProblem};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn resolve(
    statement: Node<'_, '_>,
    input: &StatementInput<'_>,
    expected: Option<&ExpectedBindings>,
) -> Result<BTreeMap<u32, RelationalInput>> {
    let (namespace, proof) = match expected {
        Some(ExpectedBindings::Invalid) => return Err(DeliveryProblem::Integrity.error()),
        Some(ExpectedBindings::Checked(entries)) => (Namespace::Retained, Some(entries.as_slice())),
        None => (Namespace::Unknown, None),
    };
    let mut corroborated = BTreeSet::new();
    let mut inputs = BTreeMap::new();
    for (id, name) in bound_parameters(statement, namespace) {
        if let Some(parameter) = input.module_parameter(statement, &name) {
            inputs.insert(id, parameter);
        } else if proof.is_some_and(|entries| entries.contains(&(id, LOCAL_DECLARATION)))
            && !input.may_name_table_parameter(&name)
        {
            corroborated.insert(name);
            inputs.insert(id, LOCAL_DECLARATION);
        }
    }
    if corroborated.len() > preceding_declarations(statement)
        || proof.is_some_and(|entries| !inputs.iter().map(|(&id, &input)| (id, input)).eq(entries.iter().copied()))
    {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(inputs)
}

/// The engine's own statement type for a variable declaration. Matched against this constant only; an absent
/// StatementType, or one redacted to `…` because it is outside the closed engine list, corroborates nothing.
const DECLARE_STATEMENT_TYPE: &str = "DECLARE";

/// Count the preceding statements in the very same native statement list that the engine typed as declarations.
/// Corroborates a typed stored proof only; it never names a variable and never reads statement text.
fn preceding_declarations(statement: Node<'_, '_>) -> usize {
    let Some(scope) = statement.parent().filter(|node| node.has_tag_name_local("Statements")) else {
        return 0;
    };
    scope
        .children()
        .filter(Node::is_element)
        .take_while(|node| *node != statement)
        .filter(|node| {
            node.has_tag_name_local("StmtSimple") && node.attribute("StatementType") == Some(DECLARE_STATEMENT_TYPE)
        })
        .count()
}
