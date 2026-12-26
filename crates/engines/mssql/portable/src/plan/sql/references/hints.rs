//! Hints belong to one selected SQL Server statement. Capture their meaning before
//! the masking, which cuts the OPTION list at a hint it doesn't know. Literal text and other statements supply no evidence.

use super::{Token, options, readings_for_grammar, word};
use culprit_model::plan::{PlanStatementHints, PortablePlan};

pub(crate) fn statement_hints(plan: &PortablePlan) -> Option<PlanStatementHints> {
    let text = plan.statement.as_deref()?;
    let mut hints = if text.trim_end_matches([';', ' ', '\r', '\n', '\t']).ends_with('…') {
        // A cut clause cannot establish the presence or absence of a hint.
        let saved = plan.facts.statement_hints?;
        if !canonical_cut(text) {
            return None;
        }
        saved
    } else {
        inspect(text)?
    };
    // Persist only choices corroborated by the selected native plan.
    hints.maxdop_one &= plan.facts.parallelism_blocker.as_deref() == Some("MaxDOPSetToOne");
    if hints.forced_loop_join {
        hints.forced_loop_join = plan.nodes().iter().any(|node| {
            node.kind == culprit_model::plan::NodeKind::Join && node.op.eq_ignore_ascii_case("Nested Loops")
        });
    }
    Some(hints)
}

fn canonical_cut(text: &str) -> bool {
    let grammar = crate::filter_grammar();
    if culprit_model::sql::redact_sql_checked(text, grammar).as_deref() != Ok(text) {
        return false;
    }
    let text = text.trim_end_matches([';', ' ', '\r', '\n', '\t']);
    let Ok(readings) = readings_for_grammar(text, grammar) else { return false };
    !readings.is_empty()
        && readings.iter().all(|tokens| tokens.len() >= 3 && word(tokens.last(), "…") && single_statement(tokens))
}

fn single_statement(tokens: &[Token<'_>]) -> bool {
    let grammar = crate::filter_grammar();
    grammar.redact_template_leads.iter().any(|lead| word(tokens.first(), lead))
        && !tokens.iter().any(|token| matches!(token, Token::Semicolon(_)))
        && grammar
            .implicit_statement_boundary
            .as_ref()
            .is_some_and(|boundary| (boundary.second_statement)(tokens).is_none())
}

fn inspect(text: &str) -> Option<PlanStatementHints> {
    let text = culprit_model::sql::without_parameter_list(text);
    let readings = readings_for_grammar(text, crate::filter_grammar()).ok()?;
    let mut readings = readings.iter().map(|tokens| hints_for_reading(text, tokens));
    let first = readings.next()??;
    readings.all(|other| other == Some(first)).then_some(first)
}

fn hints_for_reading(text: &str, tokens: &[Token<'_>]) -> Option<PlanStatementHints> {
    let scope = options::statement(text, tokens, options::TextForm::ExecutionHints)?;
    let tokens = scope.tokens;
    if !single_statement(tokens) {
        return None;
    }
    let mut hints = scope.hints;
    // The alternate inline form is part of the join, never an arbitrary substring.
    for (at, pair) in tokens.windows(2).enumerate() {
        if !word(pair.first(), "LOOP") || !word(pair.get(1), "JOIN") {
            continue;
        }
        let previous = at.checked_sub(1).and_then(|i| tokens.get(i));
        if word(previous, "INNER")
            || word(previous, "LEFT")
            || word(previous, "OUTER") && at >= 2 && word(tokens.get(at - 2), "LEFT")
        {
            hints.forced_loop_join = true;
        }
    }
    Some(hints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_canonical_statement_cut_can_carry_saved_evidence() {
        for text in ["SELECT ? …", "SELECT id FROM orders …;"] {
            assert!(canonical_cut(text), "{text}");
        }
        for text in ["SELECT ? -- …", "SELECT ?; SELECT ? …", "SELECT ?\nSELECT ? …", "…", "SELECT id…"] {
            assert!(!canonical_cut(text), "{text}");
        }
    }

    #[test]
    fn only_a_complete_unquoted_option_list_proves_the_selected_execution_choices() {
        for statement in [
            "SELECT 1 OPTION (LOOP JOIN, MAXDOP 1)",
            "select 1 option /* selection */ ( maxdop 1 , loop /* selection */ join, recompile );",
            "SELECT * FROM a INNER LOOP JOIN b ON a.id=b.id OPTION (MAXDOP 1)",
        ] {
            assert_eq!(
                inspect(statement),
                Some(PlanStatementHints { maxdop_one: true, forced_loop_join: true }),
                "{statement}"
            );
        }
        for statement in [
            "SELECT 'OPTION (LOOP JOIN, MAXDOP 1)'",
            "SELECT [LOOP JOIN], [MAXDOP 1] FROM t",
            "SELECT 1 -- OPTION (LOOP JOIN, MAXDOP 1)",
            "SELECT 1 /* OPTION (LOOP JOIN, MAXDOP 1) */",
            "SELECT 1 OPTION (MAXDOP 10)",
        ] {
            assert_eq!(inspect(statement), Some(PlanStatementHints::default()), "{statement}");
        }
        for statement in [
            "SELECT 1; SELECT 2 OPTION (MAXDOP 1)",
            "SELECT 1\nSELECT 2 OPTION (MAXDOP 1)",
            "SELECT 1 OPTION (MAXDOP 1, MAXDOP 2)",
            "SELECT 1 OPTION (MAXDOP '1')",
            "SELECT 1 OPTION (MAXDOP 1",
        ] {
            assert_eq!(inspect(statement), None, "{statement}");
        }
    }
}
