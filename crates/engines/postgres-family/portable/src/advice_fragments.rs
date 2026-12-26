//! Shared static product-authored SQL advice fragments for PostgreSQL and YugabyteDB.

use culprit_model::TableDdlSyntax;

culprit_model::declare_advice_fragments! {
    pub const SHARED_FRAGMENTS: &[AdviceFragment] = {
        CHECK_ALTER_TABLE => "ALTER TABLE ",
        VALIDATE_CONSTRAINT => " VALIDATE CONSTRAINT ",
        ROLLBACK_PREPARED => "ROLLBACK PREPARED ",
        END_SESSION_NOTE => "-- Ends the session and rolls back its open transaction\n",
        INSPECT_SLOT => "SELECT slot_name,slot_type,active,active_pid,restart_lsn,confirmed_flush_lsn ,pg_catalog.to_jsonb(s)->>'wal_status' AS wal_status ,pg_catalog.to_jsonb(s)->>'invalidation_reason' AS invalidation_reason FROM pg_catalog.pg_replication_slots s WHERE slot_name=",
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
        INCLUDE_OPEN => "\n    INCLUDE (",
        CREATE_KW => "CREATE ",
        UNIQUE_KW => "UNIQUE ",
        INDEX_KW => "INDEX ",
        ON_NEWLINE => "\n    ON ",
        WHERE_NEWLINE => "\n    WHERE ",
        DROP_INDEX => "DROP INDEX ",
        ANALYZE => "ANALYZE ",
        DEADLOCK_FOR_UPDATE => "SELECT … FROM … WHERE … FOR UPDATE;",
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
        ALTER_DATABASE => "ALTER DATABASE ",
        SET_DATABASE_OPTION => " SET ",
        SETTING_EQUALS => " = ",
        ON_ONLY => " ON ONLY ",
        USING => " USING ",
        ALTER_INDEX => "ALTER INDEX ",
        ATTACH_PARTITION => " ATTACH PARTITION ",
        GIVE_UP_SOON => "SET lock_timeout = '2s';",
        WAIT_AGAIN => "RESET lock_timeout;",
        LOCKS_EVERY_PARTITION => "-- Nobody can read or write the table and its partitions until the drop is done. It gives up if it waits 2 seconds for a lock.",
        OTHER_PARTS => "-- A partition that isn't named here needs its part, too. Scan again for the statements.",
    };
}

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

/// Database names are private. Setting names are public, quoted identifiers.
pub fn database_setting(database: &str, name: &str) -> culprit_model::AdviceSqlBuilder {
    use culprit_model::{AdviceIdentifierQuote, AdviceSql};
    let mut sql = AdviceSql::builder();
    sql.fragment(ALTER_DATABASE)
        .identifier(database, AdviceIdentifierQuote::Engine)
        .fragment(SET_DATABASE_OPTION)
        .identifier(name, AdviceIdentifierQuote::Engine)
        .fragment(SETTING_EQUALS);
    sql
}

pub fn slot_inspection_sql(name: &str) -> culprit_model::AdviceSql {
    use culprit_model::{AdviceLiteralStyle, AdviceSql};

    let mut statement = AdviceSql::builder();
    statement.fragment(INSPECT_SLOT).shown_value(name, AdviceLiteralStyle::String).fragment(SEMICOLON);
    statement.build()
}
