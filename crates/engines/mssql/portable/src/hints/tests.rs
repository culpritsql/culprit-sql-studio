use super::{HINT_NAMES, HINTS, Operand};
use crate::calls::tests::assert_shown;

/// The statement `SELECT a FROM t` with a clause at its end, before and after the masking.
fn assert_clauses(cases: &[(&str, &str)]) {
    for (clause, expected) in cases {
        assert_shown(&[(&format!("SELECT a FROM t {clause}"), &format!("SELECT a FROM t {expected}"))]);
    }
}

#[test]
fn a_hint_is_shown_with_its_number_and_the_statement_without_its_values() {
    assert_shown(&[
        ("SELECT a FROM t WHERE id = 7 OPTION (MAXDOP 1)", "SELECT a FROM t WHERE id = ? OPTION (MAXDOP 1)"),
        ("UPDATE t SET a = 5 OPTION (MIN_GRANT_PERCENT=0.5);", "UPDATE t SET a = ? OPTION (MIN_GRANT_PERCENT=0.5);"),
        ("(@P1 int)SELECT a FROM t OPTION (RECOMPILE)", "(@P1 int)SELECT a FROM t OPTION (RECOMPILE)"),
    ]);
    assert_clauses(&[
        ("option(recompile, Loop Join)", "option(recompile, Loop Join)"),
        (
            "OPTION (OPTIMIZE FOR UNKNOWN, /* Ada */ FAST 50)\nSELECT 7",
            "OPTION (OPTIMIZE FOR UNKNOWN, /* … */ FAST 50)\nSELECT ?",
        ),
    ]);
}

/// The names are SQL Server's own. Another text can be anything, also beside one of them.
#[test]
fn only_a_name_that_sql_server_has_is_shown_in_use_hint() {
    assert_clauses(&[
        (
            "OPTION (USE HINT ('DISABLE_OPTIMIZER_ROWGOAL', N'query_optimizer_compatibility_level_150'))",
            "OPTION (USE HINT ('DISABLE_OPTIMIZER_ROWGOAL', N'query_optimizer_compatibility_level_150'))",
        ),
        ("OPTION (USE HINT ('ADA', 'QUERY_PLAN_PROFILE'))", "OPTION (USE HINT ('?', 'QUERY_PLAN_PROFILE'))"),
        ("OPTION (USE HINT ('QUERY_OPTIMIZER_COMPATIBILITY_LEVEL_4711'))", "OPTION (USE HINT ('?'))"),
        ("OPTION (USE HINT ('QUERY_OPTIMIZER_COMPATIBILITY_LEVEL_Ada'))", "OPTION (USE HINT ('?'))"),
    ]);
}

#[test]
fn a_value_and_a_plan_in_a_hint_are_hidden() {
    assert_clauses(&[
        (
            "OPTION (OPTIMIZE FOR (@who = N'Ada', @n = -4711, @day UNKNOWN, @city = NULL), MAXDOP 4)",
            "OPTION (OPTIMIZE FOR (@who = '?', @n = -?, @day UNKNOWN, @city = ?), MAXDOP 4)",
        ),
        ("OPTION (OPTIMIZE FOR (@who = \"Ada\"))", "OPTION (OPTIMIZE FOR (@who = '?'))"),
        ("OPTION (USE PLAN N'<ShowPlanXML who=\"Ada\"/>', RECOMPILE)", "OPTION (USE PLAN '?', RECOMPILE)"),
        ("OPTION (FOR TIMESTAMP AS OF '2030-05-06T07:08:09')", "OPTION (FOR TIMESTAMP AS OF '?')"),
        (
            "OPTION (TABLE HINT (dbo.t, INDEX (t_by_day, [t by name]), FORCESEEK), QUERYTRACEON 9481)",
            "OPTION (TABLE HINT (dbo.t, INDEX (t_by_day, [t by name]), FORCESEEK), QUERYTRACEON 9481)",
        ),
        ("OPTION (TABLE HINT (t, INDEX (4711)))", "OPTION (TABLE HINT (t, INDEX (?)))"),
    ]);
}

/// Every other number is hidden, and behind one that no hint takes also the rest of the hints.
#[test]
fn a_number_is_shown_only_as_the_operand_of_a_hint() {
    assert_clauses(&[
        (
            "OPTION (MAX_GRANT_PERCENT = 100.00, MAXRECURSION 32767)",
            "OPTION (MAX_GRANT_PERCENT = 100.00, MAXRECURSION 32767)",
        ),
        ("OPTION (MAXRECURSION 32767, FAST 32768, RECOMPILE)", "OPTION (MAXRECURSION 32767, …"),
        ("OPTION (RECOMPILE, MAX_GRANT_PERCENT = 10.4711)", "OPTION (RECOMPILE, …"),
        ("OPTION (RECOMPILE, MAXDOP 0x41)", "OPTION (RECOMPILE, …"),
        ("OPTION (RECOMPILE, MAXDOP +1)", "OPTION (RECOMPILE, …"),
        ("OPTION (FAST 9876543210123456)", "…"),
        ("OPTION (FAST 10), 4711", "OPTION (FAST 10), ?"),
    ]);
    assert_shown(&[
        ("SELECT fast 4711 FROM t", "SELECT fast ? FROM t"),
        ("SELECT a FROM (SELECT b FROM u OPTION (FAST 10)) t", "SELECT a FROM (SELECT b FROM u OPTION (FAST ?)) t"),
    ]);
}

/// The rest of the statement is hidden from the first hint on that SQL Server doesn't have.
#[test]
fn a_hint_that_nobody_knows_is_hidden() {
    assert_clauses(&[
        ("OPTION (LABEL = 'Ada')", "…"),
        ("OPTION ()", "…"),
        ("OPTION (Ada)", "…"),
        ("OPTION (MAXDOP 1, LABEL = 'Ada', RECOMPILE)", "OPTION (MAXDOP 1, …"),
        ("OPTION (RECOMPILE, MAXDOP 1 Ada); SELECT 7", "OPTION (RECOMPILE, …; SELECT ?"),
        ("OPTION (RECOMPILE, LOOP 4711)", "OPTION (RECOMPILE, …"),
        ("OPTION (RECOMPILE, OPTIMIZE FOR (@who = Ada))", "OPTION (RECOMPILE, …"),
        ("OPTION (RECOMPILE, USE HINT (Ada))", "OPTION (RECOMPILE, …"),
        ("OPTION (RECOMPILE, MAX_GRANT_PERCENT > 4711)", "OPTION (RECOMPILE, …"),
        // The text ends in the middle of a hint.
        ("OPTION (RECOMPILE, MAXDOP 1", "OPTION (RECOMPILE, …"),
        ("OPTION (MAXDOP 1", "…"),
    ]);
}

#[test]
fn every_hint_and_every_name_is_shown() {
    for (name, operand) in HINTS {
        let hint = match operand {
            Operand::Nothing => (*name).to_owned(),
            Operand::Number => format!("{name} 1"),
            Operand::EqualNumber => format!("{name} = 1"),
            Operand::Text => format!("{name} '?'"),
            Operand::HintNames => format!("{name} ('{}')", HINT_NAMES.join("', '")),
            Operand::Parameters => format!("{name} (@p UNKNOWN)"),
            Operand::Table => format!("{name} (dbo.t, FORCESCAN)"),
        };
        let clause = format!("OPTION ({hint})");
        assert_clauses(&[(&clause, &clause)]);
    }
}
