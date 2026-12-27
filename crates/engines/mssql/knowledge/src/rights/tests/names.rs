//! Which functions of SQL Server take a name apart at its dots, and what a statement may hand to them.
use super::*;
use crate::shipped_sources::shipped_sources;

/// They read `Shop.Orders` as the object `Orders` in the schema `Shop`.
const SPLIT_AT_DOTS: [&str; 9] = [
    "HAS_PERMS_BY_NAME(",
    "fn_my_permissions(",
    "OBJECT_ID(",
    "TYPE_ID(",
    "COL_LENGTH(",
    "INDEX_COL(",
    "IDENT_CURRENT(",
    "IDENT_SEED(",
    "IDENT_INCR(",
];
/// They take the name as it is, and find nothing if it comes in brackets.
const TAKE_ONE_NAME: [&str; 9] = [
    "DB_ID(",
    "DATABASEPROPERTYEX(",
    "FILEPROPERTY(",
    "FILE_ID(",
    "SCHEMA_ID(",
    "USER_ID(",
    "SUSER_ID(",
    "IS_MEMBER(",
    "IS_ROLEMEMBER(",
];
/// A list of names that the statement itself has.
const OWN_NAMES: &str = "wanted.object_name";

/// The first argument of each call of one of these functions.
fn names<'a>(sql: &'a str, functions: &[&str]) -> Vec<(&'a str, &'a str)> {
    let mut found = Vec::new();
    for (open, _) in sql.match_indices('(') {
        let word = sql[..open].rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_').map_or(0, |before| before + 1);
        let function = &sql[word..=open];
        if functions.contains(&function) {
            found.push((function, first_argument(&sql[open + 1..])));
        }
    }
    found
}

fn first_argument(after: &str) -> &str {
    let (mut depth, mut is_text) = (0, false);
    let end = after.find(|c| {
        match c {
            '\'' => is_text = !is_text,
            '(' if !is_text => depth += 1,
            ')' if !is_text => depth -= 1,
            _ => {}
        }
        !is_text && (depth < 0 || depth == 0 && c == ',')
    });
    after[..end.unwrap_or(after.len())].trim()
}

/// A constant that the source has, with quotes doubled as often as it is nested in another text.
fn is_constant(name: &str) -> bool {
    let text = name.strip_prefix('N').unwrap_or(name);
    text.len() > 1 && text.starts_with('\'') && text.ends_with('\'') && !text.trim_matches('\'').contains('\'')
}

fn is_whole(name: &str) -> bool {
    let is_quoted =
        |part: &str| part.starts_with("QUOTENAME(") && part.ends_with(')') && part.matches('+').count() == 0;
    let dots = ["+N'.'+", "+'.'+", "+N''.''+", "+''.''+"];
    let parts = dots.iter().fold(name.to_owned(), |name, dot| name.replace(dot, "\n"));
    name == "NULL" || name == OWN_NAMES || is_constant(name) || parts.split('\n').all(is_quoted)
}

/// What a statement asks in a way that goes wrong for some names.
fn wrong(sql: &str) -> Vec<String> {
    let split = names(sql, &SPLIT_AT_DOTS).into_iter().filter(|(_, name)| !is_whole(name));
    let plain = names(sql, &TAKE_ONE_NAME).into_iter().filter(|(_, name)| name.contains("QUOTENAME("));
    split.chain(plain).map(|(function, name)| format!("{function}{name}")).collect()
}

#[test]
fn a_name_with_a_dot_or_a_bracket_reaches_each_function_whole() {
    for whole in [
        "SELECT HAS_PERMS_BY_NAME(QUOTENAME(DB_NAME()),'DATABASE','CONTROL')",
        "SELECT HAS_PERMS_BY_NAME(QUOTENAME(s.name)+N'.'+QUOTENAME(t.name),N'OBJECT',N'SELECT')",
        "SELECT HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER STATE'),OBJECT_ID(N'sys.tables'),DB_ID(),SCHEMA_ID(s.name)",
        "EXEC sys.sp_executesql N'SELECT OBJECT_ID(N''sys.tables''),DATABASEPROPERTYEX(DB_NAME(),''Edition'')'",
    ] {
        assert_eq!(wrong(whole), [""; 0], "{whole}");
    }
    for (bare, call) in [
        ("SELECT HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CONTROL')", "HAS_PERMS_BY_NAME(DB_NAME()"),
        ("SELECT OBJECT_ID(s.name+N'.'+t.name)", "OBJECT_ID(s.name+N'.'+t.name"),
        ("SELECT OBJECT_ID(QUOTENAME(s.name)+N'.'+t.name)", "OBJECT_ID(QUOTENAME(s.name)+N'.'+t.name"),
        ("SELECT OBJECT_ID(OBJECT_NAME(t.object_id))", "OBJECT_ID(OBJECT_NAME(t.object_id)"),
        ("SELECT TYPE_ID(@P1)", "TYPE_ID(@P1"),
        ("SELECT DB_ID(QUOTENAME(d.name))", "DB_ID(QUOTENAME(d.name)"),
    ] {
        assert_eq!(wrong(bare), [call], "{bare}");
    }
}

#[test]
fn no_declared_statement_and_no_source_hands_over_a_bare_name() {
    let mut found = Vec::new();
    for read in DECLARED {
        for sql in read.sql.templates(&CollectionBudget::upper_limits()).unwrap() {
            found.extend(wrong(&sql).into_iter().map(|call| format!("{}: {call}", read.id)));
        }
    }
    for (file, source) in shipped_sources() {
        found.extend(wrong(&source).into_iter().map(|call| format!("{file}: {call}")));
    }
    assert_eq!(found, [""; 0]);
}
