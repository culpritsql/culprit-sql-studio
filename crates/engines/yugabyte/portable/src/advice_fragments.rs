//! Closed static product-authored SQL advice fragments owned by YugabyteDB.

use culprit_model::{AdviceFragmentSet, AdviceSyntax};
pub use culprit_postgres_family_portable::advice_fragments as family;

culprit_model::declare_advice_fragments! {
    pub const ENGINE_FRAGMENTS: &[AdviceFragment] = {
        ASC => " ASC",
        HASH => " HASH",
        CLOSE_PAREN_HASH => ") HASH",
        WITH_COLOCATION_OPEN => " WITH (colocation = ",
        TRUE => "true",
        FALSE => "false",
        SPLIT_INTO => " SPLIT INTO ",
        TABLETS => " TABLETS",
        ATTACH_ONLY_VALID => "-- Attach a part only if its build ended without an error. An attached part can't be dropped or built again on its own.",
        TERMINATE_SESSION_PREFIX => "SELECT pg_catalog.pg_terminate_backend(a.pid) FROM pg_catalog.pg_stat_activity a\nWHERE a.pid = ",
        TERMINATE_SESSION_MID => " AND a.datname = pg_catalog.current_database()\n  AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()\n  AND COALESCE(a.application_name, '') <> 'culprit' AND a.backend_start = ",
        // Releases before 2026.1 have no function that says which node this is. So the cluster's list has to show the node at
        // an address or name of this server. The port says nothing behind the connection manager. A list without this
        // server, as in Kubernetes, forbids nothing: the process and its start have to fit in any case.
        TERMINATE_SESSION_NODE => "::timestamptz\n  AND COALESCE((SELECT pg_catalog.bool_or(pg_catalog.replace(s.uuid::text, '-', '') = ",
        TERMINATE_SESSION_ADDRESS => ")\n    FROM pg_catalog.yb_servers() s WHERE s.host = ANY (pg_catalog.string_to_array(pg_catalog.concat_ws(',',\n      pg_catalog.host(pg_catalog.inet_server_addr()), pg_catalog.replace(pg_catalog.current_setting('listen_addresses'), ' ', '')), ','))), true)",
    };
}

pub const ADVICE_FRAGMENTS: AdviceFragmentSet = AdviceFragmentSet::new(&[family::SHARED_FRAGMENTS, ENGINE_FRAGMENTS])
    .changing_no_data(&[TERMINATE_SESSION_PREFIX, family::DEADLOCK_FOR_UPDATE, family::INSPECT_SLOT]);

pub static ADVICE_SYNTAX: AdviceSyntax = AdviceSyntax {
    dot: family::DOT,
    space: family::SPACE,
    comma_space: family::COMMA_SPACE,
    semicolon: family::SEMICOLON,
    newline: family::NEWLINE,
    single_quote: family::SINGLE_QUOTE,
    open_paren: family::OPEN_PAREN,
    space_open_paren: family::SPACE_OPEN_PAREN,
    close_paren: family::CLOSE_PAREN,
    asc: Some(ASC),
    desc: family::DESC,
    include_open: Some(family::INCLUDE_OPEN),
    validate_constraint: Some((family::CHECK_ALTER_TABLE, family::VALIDATE_CONSTRAINT)),
    rollback_prepared: Some(family::ROLLBACK_PREPARED),
    end_session_note: Some(family::END_SESSION_NOTE),
    deadlock_write_lock_hint: Some(family::DEADLOCK_FOR_UPDATE),
    deadlock_rcsi: None,
    ddl: Some(&family::TABLE_DDL_SYNTAX),
};
