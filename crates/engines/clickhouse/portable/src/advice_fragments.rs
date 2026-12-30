//! Closed static product-authored SQL advice fragments owned by ClickHouse.

use culprit_model::{AdviceFragmentSet, AdviceSyntax};

culprit_model::declare_advice_fragments! {
    pub const ENGINE_FRAGMENTS: &[AdviceFragment] = {
        END_SESSION_NOTE => "-- Ends the session and rolls back its open transaction\n",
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
        ALTER_TABLE => "ALTER TABLE ",
        DROP_INDEX_MID => " DROP INDEX ",
        KILL_QUERY_PREFIX => "KILL QUERY WHERE query_id = ",
        SYNC_SEMI => " SYNC;",
        DEADLOCK_FOR_UPDATE => "SELECT … FROM … WHERE … FOR UPDATE;",
    };
}

pub const ADVICE_FRAGMENTS: AdviceFragmentSet =
    AdviceFragmentSet::new(&[ENGINE_FRAGMENTS]).changing_no_data(&[KILL_QUERY_PREFIX, DEADLOCK_FOR_UPDATE]);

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
    end_session_note: Some(END_SESSION_NOTE),
    deadlock_write_lock_hint: Some(DEADLOCK_FOR_UPDATE),
    deadlock_rcsi: None,
    ddl: None,
};
