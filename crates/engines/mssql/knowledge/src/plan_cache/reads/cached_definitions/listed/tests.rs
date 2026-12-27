use super::*;
use crate::plan_cache::reads::cached_definitions::fixture::{ranked, row};
use crate::row::{Val, replace};

const LIMITS: Limits = Limits { sql: 4_096, plan: 8_192 };

#[test]
fn a_ranking_names_each_statement_and_says_how_many_there_are() {
    let other = replace(&row(), &[("statement_start_offset", Val::Int(10)), ("statement_end_offset", Val::Int(60))]);
    let ranking = Ranking::decode(&[ranked(&row(), 4_900), ranked(&other, 4_900)]).unwrap();
    assert_eq!((ranking.statements.len(), ranking.of), (2, 4_900));
    assert_eq!((ranking.statements[1].statement_start_bytes, ranking.statements[1].statement_end_bytes), (10, 60));
    let empty = Ranking::decode(&[]).unwrap();
    assert_eq!((empty.statements.len(), empty.of), (0, 0));
    assert!(Ranking::decode(&[ranked(&row(), 0)]).is_err(), "fewer statements than rows");
}

#[test]
fn only_a_handle_goes_into_the_list() {
    let statement = |handle: &str| locator(&replace(&row(), &[("plan_handle", Val::Text(handle.into()))]));
    let asked = [statement("0x0A").unwrap(), statement("0x0B").unwrap()];
    let SqlParameter::Text(list) = parameter(&asked).unwrap() else { panic!("one text") };
    let sql = "02".repeat(64);
    assert_eq!(
        list,
        format!(
            "<statements><statement ordinal=\"0\" plan=\"0x0A\" sql=\"0x{sql}\" begin=\"0\" end=\"-1\"/>\
             <statement ordinal=\"1\" plan=\"0x0B\" sql=\"0x{sql}\" begin=\"0\" end=\"-1\"/></statements>"
        )
    );
    for refused in ["0A", "0x", "0x0", "0x00", "0x0\"", "0xZZ", &format!("0x{}", "0".repeat(130))] {
        assert!(statement(refused).is_err(), "{refused}");
    }
}

#[test]
fn a_list_reads_each_body_alone_and_asks_last_whose_plan_it_is() {
    let sql = list_sql(&LIMITS);
    let body = sql.find("FROM sys.dm_exec_text_query_plan(b.plan_handle").unwrap();
    let whose = sql.find("WHERE attribute IN('dbid','sql_handle')").unwrap();
    assert!(body < whose);
    // Each of these waits while somebody changes a module or a table. The guard calls them once, for one statement.
    assert_eq!(sql.matches("sys.dm_exec_text_query_plan(").count(), 1);
    assert_eq!(sql.matches("sys.dm_exec_sql_text(").count(), 1);
    assert_eq!(sql.matches("sys.dm_exec_query_stats").count(), 1, "one way through the counters for the whole list");
    assert!(sql.contains("<=4096 THEN") && sql.contains("<=8192 THEN"));
    assert!(sql.starts_with("DECLARE /* culprit */ @culprit_cache_updateability"));
    assert_eq!(sql.matches("DATABASEPROPERTYEX(DB_NAME(),N'Updateability')").count(), 1);
    let ranking = ranking_sql();
    assert!(ranking.contains(DATABASE_PREDICATE));
    assert!(!ranking.contains("sql_text(") && !ranking.contains("query_plan("), "the ranking reads counters alone");
}
