//! PostgreSQL-family identifier grammar. Schema, relation, column, index and constraint names accept
//! `ColId`: both categories marked “reserved” in the manuals need quoting, including the ones
//! allowed as function or type names. Restrictions on bare output labels do not apply here.

// PostgreSQL 15–18, Appendix C, PostgreSQL column (union across supported majors).
// https://www.postgresql.org/docs/18/sql-keywords-appendix.html
pub(crate) const POSTGRES: &[&str] = &[
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "binary",
    "both",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "not",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "similar",
    "some",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

// YSQL documents the base keywords and the NONCONCURRENTLY index-build modifier separately.
// https://docs.yugabyte.com/stable/api/ysql/keywords/
// https://docs.yugabyte.com/stable/api/ysql/the-sql-language/statements/ddl_create_index/
pub(crate) const YSQL: &[&str] = &[
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "binary",
    "both",
    "case",
    "cast",
    "check",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "false",
    "fetch",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "group",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "intersect",
    "into",
    "is",
    "isnull",
    "join",
    "lateral",
    "leading",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "natural",
    "nonconcurrently",
    "not",
    "notnull",
    "null",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "outer",
    "overlaps",
    "placing",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "session_user",
    "similar",
    "some",
    "symmetric",
    "table",
    "tablesample",
    "then",
    "to",
    "trailing",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
];

pub(super) fn is_reserved(token: &str, reserved: &[&str]) -> bool {
    if token.bytes().any(|byte| byte.is_ascii_uppercase()) {
        reserved.binary_search(&token.to_ascii_lowercase().as_str()).is_ok()
    } else {
        reserved.binary_search(&token).is_ok()
    }
}

pub(super) fn quote(name: &str, reserved: &[&str]) -> String {
    let simple = name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if simple && !is_reserved(name, reserved) { name.to_owned() } else { format!("\"{}\"", name.replace('"', "\"\"")) }
}

// Shared portable policy of the PostgreSQL family. Keep the two reserved-word tables independent.
pub(super) mod family {
    use crate::engines::{
        SequenceAllocationAdvice, TextSpec,
        profile::{ServerPolicyInput, TlsModeValues, TlsValues},
    };
    use crate::t;
    #[cfg(feature = "telemetry")]
    use crate::{
        Result,
        dialect::{MaintenanceKind, grammar::SqlToken as Token},
        sql::maintenance::{group_end, invalid, name_end, word},
    };
    use crate::{catalog_key, key};

    pub(in crate::engines) fn session_reset_advice(command: &str) -> Option<String> {
        matches!(command, "discard" | "reset").then(|| t!("core.engines.postgres.session_reset"))
    }

    pub(in crate::engines) fn metadata_only_type_widening(
        old_base: &str,
        old_params: Option<(u32, Option<u32>)>,
        new_base: &str,
        new_params: Option<(u32, Option<u32>)>,
    ) -> bool {
        match (old_base, new_base) {
            ("varchar", "varchar") => match (old_params, new_params) {
                (Some((old_len, None)), Some((new_len, None))) => new_len >= old_len,
                (_, None) => true,
                _ => false,
            },
            ("varchar" | "text", "text") => new_params.is_none(),
            ("numeric", "numeric") => match (old_params, new_params) {
                (Some((old_p, old_s)), Some((new_p, new_s))) => {
                    new_p >= old_p && old_s.unwrap_or(0) == new_s.unwrap_or(0)
                }
                (_, None) => true,
                _ => false,
            },
            ("varbit", "varbit") => match (old_params, new_params) {
                (Some((old_len, None)), Some((new_len, None))) => new_len >= old_len,
                (_, None) => true,
                _ => false,
            },
            _ => false,
        }
    }

    pub(in crate::engines) const TLS: TlsValues = TlsValues {
        raw_mode_trims_whitespace: false,
        raw_mode_ignores_separators: false,
        raw_mode_fallback: None,
        modes: &[
            TlsModeValues {
                value: "disable",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.disabled"),
                description: key!("ui.connection_security.description.disabled"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: false,
                uses_ca: false,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "prefer",
                aliases: &[],
                raw_aliases: &["allow"],
                label: key!("ui.connection_security.mode.preferred"),
                description: key!("ui.connection_security.description.preferred"),
                allows_plaintext: true,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: false,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "require",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.required"),
                description: key!("ui.connection_security.description.required"),
                allows_plaintext: false,
                verifies_identity: false,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: true,
            },
            TlsModeValues {
                value: "verify-ca",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.verify_ca"),
                description: key!("ui.connection_security.description.verify_ca"),
                allows_plaintext: false,
                verifies_identity: false,
                verifies_chain: true,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
            TlsModeValues {
                value: "verify-full",
                aliases: &[],
                raw_aliases: &[],
                label: key!("ui.connection_security.mode.verify_identity"),
                description: key!("ui.connection_security.description.verify_identity"),
                allows_plaintext: false,
                verifies_identity: true,
                verifies_chain: false,
                certificate_options: true,
                uses_ca: true,
                allows_trust_certificate: false,
                ca_verifies_certificate: false,
            },
        ],
        default_mode: "verify-full",
        local_default_mode: "prefer",
        mode_option: "sslmode",
        mode_aliases: &["sslmode"],
        ca_option: "sslrootcert",
        ca_aliases: &["sslrootcert"],
        ca_is_exclusive: true,
        trust_certificate_option: None,
        hostname_option: None,
    };

    pub(in crate::engines) const DEADLOCK_RETRY_DETAIL: TextSpec =
        TextSpec { key: catalog_key!("core.deadlock.fix.retry.detail_code"), args: &[("code", "SQLSTATE 40P01")] };

    pub(in crate::engines) const BULK_INSERT_PHRASE: TextSpec =
        TextSpec { key: catalog_key!("queries.bulk_insert.postgres"), args: &[] };

    pub(in crate::engines) const IDLE_IN_TRANSACTION_ADVICE: TextSpec =
        TextSpec { key: catalog_key!("core.blocking.advice.prevent.postgres"), args: &[] };

    pub(in crate::engines) const READ_STARTS: &[&str] = &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN"];

    pub(in crate::engines) const SIDE_EFFECT_FUNCTIONS: &[&str] = &[
        "pg_terminate_backend",
        "pg_cancel_backend",
        "set_config",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_switch_wal",
        "pg_create_restore_point",
        "pg_promote",
        "pg_logical_emit_message",
        "pg_notify",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_file_write",
        "nextval",
        "setval",
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "query_to_xmlschema",
        "dblink",
        "dblink_exec",
        "lo_import",
        "lo_export",
        "lo_unlink",
        "lo_create",
        "lo_from_bytea",
        "lo_put",
    ];

    pub(in crate::engines) const MONITORING_RELATIONS: &[&str] = &[
        "pg_class",
        "pg_attribute",
        "pg_namespace",
        "pg_index",
        "pg_constraint",
        "pg_type",
        "pg_proc",
        "pg_database",
        "pg_settings",
        "pg_roles",
        "pg_extension",
    ];

    pub(in crate::engines) fn side_effect_family(n: &str) -> bool {
        (n.starts_with("pg_") && n.contains("reset"))
                    || n.contains("replication_slot")
                    || n.starts_with("pg_replication_origin")
                    // pg_wal_replay_pause and friends act; pg_wal_lsn_diff only subtracts (replication-lag queries use it).
                    || (["pg_backup_", "pg_start_backup", "pg_stop_backup", "pg_wal_", "pg_switch_", "pg_log_"]
                        .iter()
                        .any(|p| n.starts_with(p))
                        && n != "pg_wal_lsn_diff")
                    || ["pg_create_", "pg_drop_", "pg_copy_", "pg_file_", "pg_read_", "pg_ls_", "pg_import_"]
                        .iter()
                        .any(|p| n.starts_with(p))
                    || n.starts_with("pg_terminate_")
                    || n.starts_with("pg_cancel_")
                    || n.starts_with("pg_promote")
                    // Functions that run SQL passed as a string: anything blocked could hide inside the literal.
                    || n.starts_with("crosstab")
                    || n.ends_with("_exec")
                    || n.starts_with("dblink")
                    || n.starts_with("query_to_")
                    || n.starts_with("lo_")
    }

    #[cfg(feature = "telemetry")]
    pub(in crate::engines) fn classify_maintenance(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        if word(tokens, 0, "VACUUM") {
            return Ok(Some(MaintenanceKind::Vacuum));
        }
        if word(tokens, 0, "ANALYZE") {
            return Ok(Some(MaintenanceKind::Statistics));
        }
        if word(tokens, 0, "CLUSTER") {
            return cluster(tokens);
        }
        if !word(tokens, 0, "REINDEX") {
            return Ok(None);
        }
        let at = if tokens.get(1) == Some(&Token::Punct('(')) { group_end(tokens, 1).ok_or_else(invalid)? } else { 1 };
        if !["INDEX", "TABLE", "SCHEMA", "DATABASE", "SYSTEM"].iter().any(|kind| word(tokens, at, kind)) {
            return Err(invalid());
        }
        let at = at + 1 + usize::from(word(tokens, at + 1, "CONCURRENTLY"));
        name_end(tokens, at).ok_or_else(invalid)?;
        Ok(Some(MaintenanceKind::IndexReindex))
    }

    #[cfg(feature = "telemetry")]
    fn cluster(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
        let at = if tokens.get(1) == Some(&Token::Punct('(')) {
            group_end(tokens, 1).ok_or_else(invalid)?
        } else {
            1 + usize::from(word(tokens, 1, "VERBOSE"))
        };
        if at != tokens.len() {
            let at = name_end(tokens, at).ok_or_else(invalid)?;
            if word(tokens, at, "USING") {
                name_end(tokens, at + 1).ok_or_else(invalid)?;
            }
        }
        Ok(Some(MaintenanceKind::Cluster))
    }

    pub(in crate::engines) fn inactive_index_state(_: ServerPolicyInput<'_>) -> crate::IndexState {
        crate::IndexState::Invalid
    }

    pub(in crate::engines) fn is_large_value_column_type(data_type: &str) -> bool {
        let lower = data_type.to_ascii_lowercase();
        matches!(lower.as_str(), "text" | "bytea" | "json" | "jsonb" | "xml" | "varchar" | "character varying")
    }

    pub(in crate::engines) fn many_keys_phrase(verb: &str) -> String {
        t!("queries.many_keys.postgres", verb = verb)
    }

    pub(in crate::engines) fn sequence_allocation_advice(_: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
        SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.postgres"))
    }

    pub(in crate::engines) fn hide_index(_: ServerPolicyInput<'_>, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }

    pub(in crate::engines) fn supports_online_rebuild(_: ServerPolicyInput<'_>) -> bool {
        false
    }

    pub(in crate::engines) fn force_plan_sql(_: &str, _: &str) -> Option<String> {
        None
    }

    pub(in crate::engines) fn fk_type_affinity(_: &str) -> Option<&'static str> {
        None
    }

    #[cfg(feature = "telemetry")]
    pub(in crate::engines) fn scoped_signal_label(_: &str, _: crate::SignalScope) -> Option<crate::i18n::Message> {
        None
    }
}
