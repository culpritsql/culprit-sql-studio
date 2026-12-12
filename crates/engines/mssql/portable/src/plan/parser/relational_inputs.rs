//! Classify only native facts that distinguish relational input kinds. Showplan's Object and ParameterList do not
//! distinguish a TVP from a typed local variable; `@` and ParameterDataType therefore never establish either kind.
//! Native schema: https://schemas.microsoft.com/sqlserver/2004/07/showplan/sql2019/showplanxml.xsd

use culprit_model::Result;
use culprit_model::plan::{
    PlanNode,
    plan_facts::{RelationalInput, RelationalInputKind as Kind, RelationalInputProvenance as Provenance},
};
use roxmltree::Node;
use std::collections::{BTreeMap, BTreeSet};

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
    let stored = matches!(context.map(|input| &input.origin), Some(StatementOrigin::StoredRedacted { .. }));
    let proven_locals = match expected {
        Some(ExpectedBindings::Checked(entries)) => Some(entries.as_slice()),
        _ => None,
    };
    let bound = direct_statement_scope(statement).then(|| bindings::parameters(statement, namespace)).flatten();
    let mut corroborated = BTreeSet::new();
    let mut inputs = BTreeMap::new();
    for (id, name) in bound.unwrap_or_default() {
        // Stored text is redacted: a declaration is never read out of it. The local kind on that path comes only
        // from the typed proof recorded at ingress, corroborated by the plan's structure below.
        let local = if stored { None } else { local_declaration(statement, &name) };
        let parameter = context.and_then(|context| context.module_parameter(statement, &name));
        match (local, parameter) {
            (Some(input), None) | (None, Some(input)) => {
                inputs.insert(id, input);
            }
            (None, None)
                if stored
                    && proven_locals.is_some_and(|entries| entries.contains(&(id, LOCAL_DECLARATION)))
                    && !context.is_some_and(|context| context.may_name_table_parameter(&name)) =>
            {
                corroborated.insert(name);
                inputs.insert(id, LOCAL_DECLARATION);
            }
            _ => {}
        }
    }
    if corroborated.len() > preceding_declarations(statement) {
        return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    }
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

const LOCAL_DECLARATION: RelationalInput =
    RelationalInput { kind: Kind::LocalTableVariable, provenance: Provenance::NativeDeclaration };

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
    (declarations == 1).then_some(LOCAL_DECLARATION)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_model::error_detail::DeliveryProblem;
    use culprit_model::plan::ParsedPlan;
    use culprit_model::plan::plan_facts::{
        RelationalInput, RelationalInputKind as Kind, RelationalInputProvenance as Provenance,
    };

    use crate::plan::parser::{ExpectedBindings, StatementInput, StatementOrigin, read_selected_statement};
    use crate::plan::showplan::redact_showplan;

    const LOCAL_SINGLE: &str = r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementId="1" StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE"/><StmtSimple StatementId="2" StatementText="SELECT value FROM @Rows WHERE value = 9264" QueryHash="0x0123456789ABCDEF" StatementType="SELECT" StatementSubTreeCost="15"><QueryPlan>
<RelOp NodeId="0" PhysicalOp="Sort" LogicalOp="Sort" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="15">
  <OutputList><ColumnReference Table="[@Rows]" Column="value"/></OutputList>
  <Sort Distinct="false"><OrderBy><OrderByColumn Ascending="true"><ColumnReference Table="[@Rows]" Column="value"/></OrderByColumn></OrderBy>
    <RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="false" EstimateRows="1" EstimatedRowsRead="1" EstimatedTotalSubtreeCost="1">
      <OutputList><ColumnReference Table="[@Rows]" Column="value"/></OutputList>
      <TableScan Ordered="false"><Object Table="[@Rows]"/></TableScan>
    </RelOp>
  </Sort>
</RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

    const LOCAL_TWO: &str = r#"<ShowPlanXML Version="1.539" Build="16.0.1000.6" xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
  <StmtSimple StatementId="1" StatementText="DECLARE @BuildRows TABLE (id int)" StatementType="DECLARE"/>
  <StmtSimple StatementId="2" StatementText="/* comment */ DECLARE @ProbeRows TABLE (id int)" StatementType="DECLARE"/>
  <StmtSimple StatementId="3" StatementText="SELECT b.id FROM @BuildRows b JOIN @ProbeRows p ON b.id = p.id" QueryHash="0x0123456789ABCDEF" StatementType="SELECT">
    <QueryPlan>
      <RelOp NodeId="0" PhysicalOp="Hash Match" LogicalOp="Inner Join" Parallel="false">
        <Hash>
          <RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan"><TableScan><Object Table="[@BuildRows]" Alias="[b]"/></TableScan></RelOp>
          <RelOp NodeId="2" PhysicalOp="Table Scan" LogicalOp="Table Scan"><TableScan><Object Table="[@ProbeRows]" Alias="[p]"/></TableScan></RelOp>
        </Hash>
      </RelOp>
    </QueryPlan>
  </StmtSimple>
</Statements></Batch></BatchSequence></ShowPlanXML>"#;

    fn stored_input<'a>(
        bindings: Option<ExpectedBindings>,
        text: Option<&'a str>,
        table_parameters: Option<&'a BTreeMap<String, Vec<String>>>,
    ) -> StatementInput<'a> {
        StatementInput {
            query_hash: Some("0x0123456789ABCDEF"),
            text,
            table_parameters,
            origin: StatementOrigin::StoredRedacted { bindings },
        }
    }

    /// Build a test variant and prove the pattern matched, so a stale pattern fails instead of testing nothing.
    fn variant(source: &str, from: &str, to: &str) -> String {
        let changed = source.replace(from, to);
        assert_ne!(changed, source, "variant pattern did not match: {from}");
        changed
    }

    fn variant_once(source: &str, from: &str, to: &str) -> String {
        let changed = source.replacen(from, to, 1);
        assert_ne!(changed, source, "variant pattern did not match: {from}");
        changed
    }

    fn expect_integrity_error(result: culprit_model::Result<ParsedPlan<crate::plan::MssqlPlanFacts>>, label: &str) {
        let err = result.err().unwrap_or_else(|| panic!("{label}: expected Integrity error"));
        assert_eq!(
            err.detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{label}: {err:?}"
        );
    }

    #[test]
    fn stored_redacted_corroborates_local_table_variable_structurally_and_refuses_forgeries() {
        let grammar = crate::PLAN_POLICY.grammar();
        let local = RelationalInput { kind: Kind::LocalTableVariable, provenance: Provenance::NativeDeclaration };
        let unresolved = RelationalInput { kind: Kind::Unknown, provenance: Provenance::Unresolved };

        // 1. Single local table variable after S5 redacts DECLARE @Rows TABLE (...) to "DECLARE …".
        let redacted_single = redact_showplan(LOCAL_SINGLE, grammar);
        assert!(redacted_single.contains(r#"StatementText="DECLARE …""#), "{redacted_single}");
        assert!(!redacted_single.contains("DECLARE @Rows"), "{redacted_single}");
        let parsed = read_selected_statement(
            &redacted_single,
            stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
        )
        .expect("stored redacted local table variable corroborates structurally");
        assert_eq!(parsed.plan.root.children[0].facts.relational_input, Some(local));

        // 2. Two distinct local table variables with two preceding redacted DECLARE statements (including leading comment).
        let redacted_two = redact_showplan(LOCAL_TWO, grammar);
        assert!(redacted_two.contains(r#"StatementText="DECLARE …""#), "{redacted_two}");
        assert!(redacted_two.contains(r#"StatementText="/* … */ DECLARE …""#), "{redacted_two}");
        let parsed_two = read_selected_statement(
            &redacted_two,
            stored_input(Some(ExpectedBindings::Checked(vec![(1, local), (2, local)])), None, None),
        )
        .expect("two redacted DECLARE statements corroborate two distinct local table variables");
        assert!(parsed_two.plan.root.children.iter().all(|node| node.facts.relational_input == Some(local)));

        // 3. Uncorroborated StoredRedacted { bindings: None } stays Unknown/Unresolved.
        let uncorroborated = read_selected_statement(&redacted_single, stored_input(None, None, None)).unwrap();
        assert_eq!(uncorroborated.plan.root.children[0].facts.relational_input, Some(unresolved));

        // 4. ExpectedBindings::Invalid fails closed with Integrity.
        expect_integrity_error(
            read_selected_statement(&redacted_single, stored_input(Some(ExpectedBindings::Invalid), None, None)),
            "invalid",
        );

        // 5. Forged NodeId (wrong operator / nonexistent id) fails closed with Integrity.
        for forged_id in [0u32, 99u32] {
            expect_integrity_error(
                read_selected_statement(
                    &redacted_single,
                    stored_input(Some(ExpectedBindings::Checked(vec![(forged_id, local)])), None, None),
                ),
                &format!("forged_id={forged_id}"),
            );
        }

        // 6. Wrong kind or provenance is never corroborated structurally.
        for wrong in [
            RelationalInput { kind: Kind::TableValuedParameter, provenance: Provenance::NativeParameterMetadata },
            RelationalInput { kind: Kind::LocalTableVariable, provenance: Provenance::NativePlan },
            RelationalInput { kind: Kind::TemporaryTable, provenance: Provenance::NativePlan },
        ] {
            expect_integrity_error(
                read_selected_statement(
                    &redacted_single,
                    stored_input(Some(ExpectedBindings::Checked(vec![(1, wrong)])), None, None),
                ),
                &format!("wrong={wrong:?}"),
            );
        }

        // 7. Missing preceding DECLARE statement fails closed.
        let no_declare = redact_showplan(
            &variant(
                LOCAL_SINGLE,
                r#"<StmtSimple StatementId="1" StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE"/>"#,
                "",
            ),
            grammar,
        );
        expect_integrity_error(
            read_selected_statement(
                &no_declare,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
            ),
            "no_declare",
        );

        // 8. Preceding non-DECLARE redacted statement (e.g. EXEC … or SET …) cannot corroborate DECLARE.
        let exec_preceding = redact_showplan(
            &variant(
                LOCAL_SINGLE,
                r#"StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE""#,
                r#"StatementText="EXEC dbo.setup" StatementType="EXEC""#,
            ),
            grammar,
        );
        expect_integrity_error(
            read_selected_statement(
                &exec_preceding,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
            ),
            "exec_preceding",
        );

        // 9. Preceding DECLARE in a different <Batch> is outside direct statement scope and fails closed.
        let other_batch = redact_showplan(
            &variant(
                LOCAL_SINGLE,
                r#"<StmtSimple StatementId="1" StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE"/>"#,
                r#"</Statements></Batch><Batch><Statements>"#,
            ),
            grammar,
        );
        let other_batch = variant_once(
            &other_batch,
            "<Batch><Statements>",
            r#"<Batch><Statements><StmtSimple StatementId="1" StatementText="DECLARE …" StatementType="DECLARE"/>"#,
        );
        expect_integrity_error(
            read_selected_statement(
                &other_batch,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
            ),
            "other_batch",
        );

        // 10. One preceding DECLARE cannot corroborate two distinct claimed local table variables.
        let only_one_declare = redact_showplan(
            &variant(
                LOCAL_TWO,
                r#"<StmtSimple StatementId="2" StatementText="/* comment */ DECLARE @ProbeRows TABLE (id int)" StatementType="DECLARE"/>"#,
                "",
            ),
            grammar,
        );
        expect_integrity_error(
            read_selected_statement(
                &only_one_declare,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local), (2, local)])), None, None),
            ),
            "only_one_declare",
        );

        // 11. Conflicting module TVP parameter metadata refuses LocalTableVariable corroboration.
        let mut tvp_params = BTreeMap::new();
        tvp_params.insert("@rows".to_string(), vec!["value".to_string()]);
        expect_integrity_error(
            read_selected_statement(
                &redacted_single,
                stored_input(
                    Some(ExpectedBindings::Checked(vec![(1, local)])),
                    Some("SELECT value FROM @Rows WHERE value = ?"),
                    Some(&tvp_params),
                ),
            ),
            "tvp_conflict",
        );

        // 12. The same conflict with the exact spelling of the bound name also refuses.
        let mut exact_tvp_params = BTreeMap::new();
        exact_tvp_params.insert("@Rows".to_string(), vec!["value".to_string()]);
        expect_integrity_error(
            read_selected_statement(
                &redacted_single,
                stored_input(
                    Some(ExpectedBindings::Checked(vec![(1, local)])),
                    Some("SELECT value FROM @Rows WHERE value = ?"),
                    Some(&exact_tvp_params),
                ),
            ),
            "tvp_conflict_exact_case",
        );

        // 13. A table-valued parameter that differs only by case refuses corroboration even when its statement
        // text is not supplied, so no statement identity check can hide the collision.
        expect_integrity_error(
            read_selected_statement(
                &redacted_single,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, Some(&tvp_params)),
            ),
            "tvp_conflict_any_case_without_text",
        );

        // 14. A preceding statement without a StatementType gives no corroboration, whatever its text says.
        let absent_type = redact_showplan(
            &variant(
                LOCAL_SINGLE,
                r#"StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE"/>"#,
                r#"StatementText="DECLARE @Rows TABLE (value int NOT NULL)"/>"#,
            ),
            grammar,
        );
        assert!(absent_type.contains(r#"StatementText="DECLARE …""#), "{absent_type}");
        assert!(!absent_type.contains(r#"StatementType="DECLARE""#), "{absent_type}");
        expect_integrity_error(
            read_selected_statement(
                &absent_type,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
            ),
            "absent_statement_type",
        );

        // 15. A StatementType outside the closed engine list is redacted to "…" and gives no corroboration,
        // whatever the redacted statement text says.
        let unrecognised_type = redact_showplan(
            &variant(
                LOCAL_SINGLE,
                r#"StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE""#,
                r#"StatementText="DECLARE @Rows TABLE (value int NOT NULL)" StatementType="DECLARE TABLE""#,
            ),
            grammar,
        );
        assert!(unrecognised_type.contains(r#"StatementType="…""#), "{unrecognised_type}");
        assert!(!unrecognised_type.contains("DECLARE TABLE"), "{unrecognised_type}");
        expect_integrity_error(
            read_selected_statement(
                &unrecognised_type,
                stored_input(Some(ExpectedBindings::Checked(vec![(1, local)])), None, None),
            ),
            "unrecognised_statement_type",
        );
    }
}
