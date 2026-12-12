//! Closed static product-authored SQL advice fragments owned by SQLite.

use culprit_model::{AdviceFragmentSet, AdviceSyntax, TableDdlSyntax};

culprit_model::declare_advice_fragments! {
    pub const ENGINE_FRAGMENTS: &[AdviceFragment] = {
        DOT => ".",
        SPACE => " ",
        COMMA_SPACE => ", ",
        SEMICOLON => ";",
        NEWLINE => "\n",
        SINGLE_QUOTE => "'",
        OPEN_PAREN => "(",
        SPACE_OPEN_PAREN => " (",
        CLOSE_PAREN => ")",
        DESC => " DESC",
        CREATE_KW => "CREATE ",
        UNIQUE_KW => "UNIQUE ",
        INDEX_IF_NOT_EXISTS => "INDEX IF NOT EXISTS ",
        INDEX_KW => "INDEX ",
        ON_NEWLINE => "\n    ON ",
        WHERE_NEWLINE => "\n    WHERE ",
        WRITE_LOCK_NOTE => ";\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.",
        DROP_INDEX_IF_EXISTS => "DROP INDEX IF EXISTS ",
        ANALYZE => "ANALYZE ",
        BEGIN_IMMEDIATE => "BEGIN IMMEDIATE;",
        CREATE_TABLE => "CREATE TABLE ",
        DDL_OPEN_BODY => " (\n",
        DDL_COL_SEP => ",\n",
        DDL_COL_INDENT => "  ",
        NOT_NULL => "NOT NULL",
        NULL_KW => "NULL",
        DEFAULT_KW => " DEFAULT ",
        DDL_CONSTRAINT => "  CONSTRAINT ",
        DDL_PRIMARY_KEY_OPEN => " PRIMARY KEY (",
        DDL_FOREIGN_KEY_OPEN => " FOREIGN KEY (",
        DDL_REFERENCES => ") REFERENCES ",
        DDL_CLOSE_BODY => "\n)",
        DDL_ON => " ON ",
        DDL_INCLUDE_OPEN => " INCLUDE (",
        DDL_WHERE => " WHERE ",
        PRAGMA => "PRAGMA ",
        SETTING_EQUALS => " = ",
        ANALYZE_ALL => "ANALYZE;",
        INCREMENTAL_VACUUM => "PRAGMA incremental_vacuum;",
        ENABLE_INCREMENTAL_VACUUM => "PRAGMA auto_vacuum = INCREMENTAL;\nVACUUM;",
        CHECK_FOREIGN_KEYS => "PRAGMA foreign_key_check;\nPRAGMA foreign_keys = ON;",
    };
}

culprit_model::declare_advice_fragments! {
    pub const SETTING_NAMES: &[AdviceFragment] = {
        FOREIGN_KEYS => "foreign_keys",
        JOURNAL_MODE => "journal_mode",
        SYNCHRONOUS => "synchronous",
        BUSY_TIMEOUT => "busy_timeout",
        CACHE_SIZE => "cache_size",
        MMAP_SIZE => "mmap_size",
        WORK_MEM => "work_mem",
        MAX_CONNECTIONS => "max_connections",
    };
}

pub const ADVICE_FRAGMENTS: AdviceFragmentSet = AdviceFragmentSet::new(&[ENGINE_FRAGMENTS, SETTING_NAMES]);

pub static TABLE_DDL_SYNTAX: TableDdlSyntax = TableDdlSyntax {
    create_table: CREATE_TABLE,
    open_body: DDL_OPEN_BODY,
    col_sep: DDL_COL_SEP,
    col_indent: DDL_COL_INDENT,
    not_null: NOT_NULL,
    null_kw: NULL_KW,
    default_kw: DEFAULT_KW,
    constraint_kw: DDL_CONSTRAINT,
    primary_key_open: DDL_PRIMARY_KEY_OPEN,
    foreign_key_open: DDL_FOREIGN_KEY_OPEN,
    references_kw: DDL_REFERENCES,
    close_body: DDL_CLOSE_BODY,
    create_kw: CREATE_KW,
    unique_kw: UNIQUE_KW,
    index_kw: INDEX_KW,
    on_kw: DDL_ON,
    include_open: DDL_INCLUDE_OPEN,
    where_kw: DDL_WHERE,
    clustering_keywords: [None, None],
};

pub static ADVICE_SYNTAX: AdviceSyntax = AdviceSyntax {
    dot: DOT,
    space: SPACE,
    comma_space: COMMA_SPACE,
    semicolon: SEMICOLON,
    newline: NEWLINE,
    single_quote: SINGLE_QUOTE,
    open_paren: OPEN_PAREN,
    space_open_paren: SPACE_OPEN_PAREN,
    close_paren: CLOSE_PAREN,
    asc: None,
    desc: DESC,
    include_open: None,
    validate_constraint: None,
    rollback_prepared: None,
    end_session_note: None,
    deadlock_write_lock_hint: Some(BEGIN_IMMEDIATE),
    deadlock_rcsi: None,
    ddl: Some(&TABLE_DDL_SYNTAX),
};
