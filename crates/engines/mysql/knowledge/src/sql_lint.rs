//! MySQL-family online DDL options and wording for already qualified edits.
use culprit_check_kit::Words;
use culprit_model::{Fix, t};

pub const CREATE_OPTIONS: &str = " ALGORITHM=INPLACE LOCK=NONE";
pub const ALTER_OPTIONS: &str = ", ALGORITHM=INPLACE, LOCK=NONE";

pub fn uses_online_ddl(upper: &[String]) -> bool {
    upper.windows(3).any(|w| w == ["LOCK", "=", "NONE"] || w == ["ALGORITHM", "=", "INSTANT"])
        || upper.windows(2).any(|w| w == ["LOCK", "NONE"] || w == ["ALGORITHM", "INSTANT"])
}

pub fn create_index_words(name: &str, table: &str, size: &str, sql: &str, edit: Option<String>) -> Words {
    Words {
        title: t!("view.sql_lint.create_index.mysql.title", table = name, size = size),
        summary: t!("view.sql_lint.create_index.mysql.summary", sql = sql, table = table, size = size),
        fix: Some(Fix {
            summary: t!("view.sql_lint.create_index.mysql.fix"),
            sql: edit.map(culprit_model::SuggestedSql::user_statement),
            cost: Some(t!("view.sql_lint.create_index.mysql.cost")),
        }),
        impact_label: size.to_owned(),
        verify: vec![t!("view.sql_lint.create_index.verify")],
        ..Words::default()
    }
}

pub fn drop_index_words(index: &str, name: &str, table: &str, size: &str, sql: &str, edit: Option<String>) -> Words {
    Words {
        title: t!("view.sql_lint.drop_index.mysql.title", index = index, table = name, size = size),
        summary: t!("view.sql_lint.drop_index.mysql.summary", sql = sql, index = index, table = table, size = size),
        fix: Some(Fix {
            summary: t!("view.sql_lint.drop_index.mysql.fix"),
            sql: edit.map(culprit_model::SuggestedSql::user_statement),
            cost: None,
        }),
        verify: vec![t!("view.sql_lint.drop_index.mysql.verify")],
        ..Words::default()
    }
}

pub fn alter_table_words(name: &str, table: &str, size: &str, sql: &str, edit: Option<String>) -> Words {
    Words {
        title: t!("view.sql_lint.mysql_online_ddl.title", table = name, size = size),
        summary: t!("view.sql_lint.mysql_online_ddl.summary", sql = sql, table = table, size = size),
        fix: Some(Fix {
            summary: t!("view.sql_lint.mysql_online_ddl.fix"),
            sql: edit.map(culprit_model::SuggestedSql::user_statement),
            cost: None,
        }),
        verify: vec![t!("view.sql_lint.mysql_online_ddl.verify")],
        ..Words::default()
    }
}
