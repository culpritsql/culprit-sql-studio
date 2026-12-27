use super::fixture::read;
use super::*;
use crate::capture_recipes::DECLARED;
use crate::row::Val;
use culprit_model::sql::lexer::{Token, literal_fragments_for_grammar, readings_for_grammar};

#[test]
fn generated_batches_round_trip_monitoring_and_requested_command_ownership_separately() {
    let row = NativeRow::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    for sql in [
        "SELECT N'/* culprit */' AS label",
        "WITH x AS(SELECT 1 AS n) SELECT n FROM x",
        "SET LOCK_TIMEOUT 2000",
        "DBCC SHOW_STATISTICS(N't',N'i') WITH HISTOGRAM",
    ] {
        let monitoring = monitoring_batch(sql);
        let classified = read(&row, Some(&monitoring));
        assert_eq!(classified.origin, StatementOrigin::CulpritMonitoring);
        assert_eq!(classified.template_id, Some(template_id(sql)));
        let requested = requested_batch(sql);
        let classified = read(&row, Some(&requested));
        assert_eq!(classified.origin, StatementOrigin::Culprit);
        assert!(classified.template_id.is_none(), "requested commands are not collector templates");
    }
}

#[test]
fn boxed_negative_cloud_fact_does_not_supply_missing_engine_ownership_or_hide_internal_queries() {
    for (engine, cloud, expected) in [
        (Val::Int(0), Val::Int(0), StatementOrigin::Application),
        (Val::Null, Val::Int(0), StatementOrigin::Unknown),
        (Val::Int(0), Val::Null, StatementOrigin::Unknown),
        (Val::Int(1), Val::Int(0), StatementOrigin::EngineInternal),
        (Val::Int(0), Val::Int(1), StatementOrigin::EngineInternal),
    ] {
        let row = NativeRow::of(&[("engine_internal", engine), ("cloud_internal", cloud)]);
        assert_eq!(read(&row, Some("SELECT id FROM dbo.items")).origin, expected);
    }
}

#[test]
fn provenance_uses_real_comments_and_keeps_unknowns_explicit() {
    let user = NativeRow::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    assert_eq!(
        read(&user, Some("SELECT /* culprit */ /* culprit:monitor */ 1")).origin,
        StatementOrigin::CulpritMonitoring
    );
    assert_eq!(read(&user, Some("SELECT /* culprit */ 1")).origin, StatementOrigin::Culprit);
    for sql in [
        "SELECT N'/* culprit */'",
        "SELECT [/* culprit */] FROM t",
        "SELECT 1 -- /* culprit */",
        "SELECT /* outer /* culprit */ */ 1",
    ] {
        assert_eq!(read(&user, Some(sql)).origin, StatementOrigin::Application);
    }
    assert_eq!(read(&user, None).origin, StatementOrigin::Unknown);
    assert_eq!(read(&user, Some("SELECT /* unfinished")).origin, StatementOrigin::Unknown);
    let internal = NativeRow::of(&[("engine_internal", Val::Int(1))]);
    assert_eq!(read(&internal, None).origin, StatementOrigin::EngineInternal);
}

/// The statements of a batch that Culprit wouldn't know as its own in Query Store, also those that run from a string.
/// Query Store keeps each statement by itself, from its first word on.
fn unmarked(sql: &str, found: &mut Vec<String>) {
    let grammar = culprit_mssql_portable::filter_grammar();
    let is = |word: &str, list: &[&str]| list.iter().any(|other| word.eq_ignore_ascii_case(other));
    let mut starts = Vec::new();
    let (mut depth, mut previous) = (0, "");
    for token in &readings_for_grammar(sql, grammar).unwrap()[0] {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => depth -= 1,
            Token::Word(word)
                if depth == 0
                    && is(word, &["SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "EXEC", "EXECUTE"])
                    && !is(previous, &["UNION", "ALL", "EXCEPT", "INTERSECT"]) =>
            {
                starts.push(word.as_ptr() as usize - sql.as_ptr() as usize);
            }
            _ => {}
        }
        previous = if let Token::Word(word) = token { word } else { "" };
    }
    let ends = starts.iter().skip(1).copied().chain([sql.len()]);
    let user = NativeRow::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    for (start, end) in starts.iter().zip(ends) {
        let statement = &sql[*start..end];
        if !read(&user, Some(statement)).origin.is_culprit() {
            found.push(statement.chars().take(100).collect());
        }
    }
    for literal in literal_fragments_for_grammar(sql, grammar).unwrap() {
        let nested = literal.trim_matches('\'').replace("''", "'");
        let words = readings_for_grammar(&nested, grammar).unwrap_or_default();
        // A name such as N'SELECT' and the rest of a statement that began in another string don't begin one.
        if let Some([Token::Word(first), _, _, ..]) = words.first().map(Vec::as_slice)
            && is(first, &["SELECT", "INSERT", "EXEC", "WITH", "DECLARE", "SET", "IF", "BEGIN", "USE"])
        {
            unmarked(&nested, found);
        }
    }
}

#[test]
fn each_statement_of_each_read_tells_query_store_that_it_is_from_culprit() {
    let mut without = Vec::new();
    for read in DECLARED {
        for sql in read.sql.templates(&culprit_protocol::CollectionBudget::default()).unwrap() {
            let mut found = Vec::new();
            unmarked(&monitoring_batch(&sql), &mut found);
            without.extend(found.into_iter().map(|statement| format!("{}: {statement}", read.id)));
        }
    }
    assert!(without.is_empty(), "{without:#?}");
    for (sql, expected) in [
        ("SELECT /* culprit */ 1; SELECT 2", 1),
        ("/* culprit */ SELECT 1", 1),
        ("SELECT TOP (5) /* culprit */ (SELECT 1); SELECT N'/* culprit */'", 1),
        ("EXEC /* culprit */ sys.sp_executesql N'SELECT /* culprit */ name FROM sys.objects'", 0),
        ("EXEC /* culprit */ sys.sp_executesql N'/* culprit */ SELECT name FROM sys.objects'", 1),
        ("IF 1=1 INSERT /* culprit */ @a SELECT /* culprit */ N'SELECT' UNION ALL SELECT 2", 0),
    ] {
        let mut found = Vec::new();
        unmarked(sql, &mut found);
        assert_eq!(found.len(), expected, "{sql}: {found:?}");
    }
}
