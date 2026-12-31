//! Shared portable policy for PostgreSQL and YugabyteDB.

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
pub mod partitioned;
pub mod plan;

#[cfg(feature = "native-profile")]
pub use brief_rules::BRIEF_RULES;

use culprit_model::{
    Capability, SequenceAllocationAdvice, ServerPolicyInput, TextSpec, TlsModeValues, TlsValues, catalog_key,
    i18n::CatalogKey, key, profile::ClassifiedLockKind, t,
};
#[cfg(feature = "native-profile")]
use culprit_model::{
    MaintenanceKind, Result, SqlToken as Token,
    dialect::maintenance::{group_end, invalid, name_end, word},
};

/// What a scan calls a table that is split into partitions.
pub const PARTITIONED_TABLE_KIND: &str = "partitioned";

pub fn is_catalog_schema(schema: &str) -> bool {
    ["pg_catalog", "pg_toast"].iter().any(|name| name.eq_ignore_ascii_case(schema))
}

fn is_reserved(token: &str, reserved: &[&str]) -> bool {
    if token.bytes().any(|byte| byte.is_ascii_uppercase()) {
        reserved.binary_search(&token.to_ascii_lowercase().as_str()).is_ok()
    } else {
        reserved.binary_search(&token).is_ok()
    }
}

pub fn quote(name: &str, reserved: &[&str]) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
    if name.is_empty() {
        return Err(culprit_model::dialect::EmptyIdentifier);
    }
    let simple = name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if simple && !is_reserved(name, reserved) {
        Ok(name.to_owned())
    } else {
        Ok(format!("\"{}\"", name.replace('"', "\"\"")))
    }
}

pub fn session_reset_advice(command: &str) -> Option<String> {
    matches!(command, "discard" | "reset").then(|| t!("core.engines.postgres.session_reset"))
}

pub fn metadata_only_type_widening(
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
            (Some((old_p, old_s)), Some((new_p, new_s))) => new_p >= old_p && old_s.unwrap_or(0) == new_s.unwrap_or(0),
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

pub const TLS: TlsValues = TlsValues {
    raw_mode_trims_whitespace: false,
    raw_mode_ignores_separators: false,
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
    mode_aliases: &["sslmode", "ssl-mode", "ssl_mode"],
    ca_option: "sslrootcert",
    ca_aliases: &["sslrootcert", "sslca", "ssl-ca", "ssl_ca"],
    ca_is_exclusive: true,
    system_ca_selector: true,
    trust_certificate_option: None,
    hostname_option: None,
};

/// Well-known libpq / JDBC PostgreSQL non-security driver keys accepted in pasted strings without effect.
pub const IGNORED_CONNECTION_OPTIONS: &[&str] = &[
    "connect_timeout",
    "connecttimeout",
    "socketTimeout",
    "loginTimeout",
    "application_name",
    "applicationName",
    "fallback_application_name",
    "keepalives",
    "keepalives_idle",
    "keepalives_interval",
    "keepalives_count",
    "tcp_user_timeout",
    "tcpKeepAlive",
    "client_encoding",
    "binaryTransfer",
    "prepareThreshold",
    "defaultRowFetchSize",
];

pub const CAPABILITY_LABELS: &[(Capability, CatalogKey<'static>)] =
    &[(Capability::StatementStats, catalog_key!("core.model.capability.pg_stat_statements"))];

pub const DEADLOCK_RETRY_DETAIL: TextSpec =
    TextSpec { key: catalog_key!("core.deadlock.fix.retry.detail_code"), args: &[("code", "SQLSTATE 40P01")] };

pub static QUERY_WORK: culprit_model::PlanQueryWork = culprit_model::PlanQueryWork {
    locking_read_clauses: &[
        &["FOR", "UPDATE"],
        &["FOR", "NO", "KEY", "UPDATE"],
        &["FOR", "SHARE"],
        &["FOR", "KEY", "SHARE"],
    ],
    locking_table_hint: None,
    reports_row_locks: true,
    inspect_hints: None,
    not_in: Some(culprit_model::PlanNotInWork {
        kind: culprit_model::NotInWorkKind::Subplan,
        repeated_nodes: not_in_subplans,
        title: || culprit_model::message!("insight.not_in.title.postgres"),
        detail: |_| culprit_model::message!("insight.not_in.detail.postgres"),
    }),
    correlated_subquery: Some(culprit_model::PlanCorrelatedSubquery {
        cost_per_use: false,
        detail: |table| match table {
            Some(table) => {
                culprit_model::message!("insight.correlated_subquery.detail.postgres_reading", table = table)
            }
            None => culprit_model::message!("insight.correlated_subquery.detail.postgres"),
        },
    }),
    buffered_loop: None,
    judges_loop: None,
};

fn not_in_subplans(node: &culprit_model::plan::PlanNode) -> Option<Vec<&culprit_model::plan::PlanNode>> {
    let condition = node.predicate.as_deref()?.to_ascii_lowercase();
    (condition.contains("not (") && condition.contains("subplan") && !condition.contains("hashed subplan")).then(|| {
        node.children
            .iter()
            .filter(|child| {
                child.facts().parent_relationship == Some(culprit_model::plan::PlanParentRelationship::SubPlan)
            })
            .collect()
    })
}

pub fn unsupported_explain_format(text: &str) -> Option<CatalogKey<'static>> {
    let text = text.trim_start();
    let first = text.lines().next().unwrap_or_default().trim();
    (first.starts_with("- Plan:") || text.contains("<explain xmlns="))
        .then_some(catalog_key!("engine.plans.unrecognized.postgres_xml_yaml"))
}

pub const BULK_INSERT_PHRASE: TextSpec = TextSpec { key: catalog_key!("queries.bulk_insert.postgres"), args: &[] };

pub const IDLE_IN_TRANSACTION_ADVICE: TextSpec =
    TextSpec { key: catalog_key!("core.blocking.advice.prevent.postgres"), args: &[] };

pub fn is_postgres_lock_wait(wait_type: &str) -> bool {
    wait_type.starts_with("Lock")
}

/// An advisory lock can last until the session ends. The activity view names the kind after "Lock: ".
pub fn lock_can_belong_to_session(wait_type: Option<&str>, resource: Option<&str>) -> bool {
    let kind = wait_type.and_then(|wait| wait.strip_prefix("Lock: "));
    [kind, resource].into_iter().flatten().any(|kind| matches!(kind, "advisory" | "userlock"))
}

pub fn classify_postgres_lock(
    _wait_type: Option<&str>,
    mode: Option<&str>,
    resource: Option<&str>,
) -> Option<ClassifiedLockKind> {
    if matches!(resource, Some("transactionid") | Some("tuple")) {
        return Some(ClassifiedLockKind::Row);
    }
    let mode = mode?;
    Some(match mode {
        "AccessExclusiveLock" => ClassifiedLockKind::TableWideExclusive,
        m if m.ends_with("Lock") => ClassifiedLockKind::Named(m.to_string()),
        m => ClassifiedLockKind::NamedMode(m.to_string()),
    })
}

pub const READ_STARTS: &[&str] = &["SELECT", "WITH", "TABLE", "VALUES", "SHOW", "EXPLAIN"];

pub const SIDE_EFFECT_FUNCTIONS: &[&str] = &[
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

pub const MONITORING: culprit_model::MonitoringProfile = culprit_model::MonitoringProfile {
    schemas: &["information_schema", "pg_catalog"],
    relation_prefixes: &["pg_stat_"],
    relations: MONITORING_RELATIONS,
    functions: &["pg_options_to_table", "pg_stat_reset", "pg_stat_statements_reset"],
    bookkeeping_tables: culprit_model::MonitoringProfile::PORTABLE.bookkeeping_tables,
    statement_keywords: &[],
};

const MONITORING_RELATIONS: &[&str] = &[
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

pub fn side_effect_family(n: &str) -> bool {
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

#[cfg(feature = "native-profile")]
pub fn classify_maintenance(tokens: &[Token<'_>]) -> Result<Option<MaintenanceKind>> {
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

#[cfg(feature = "native-profile")]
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

pub fn inactive_index_state(_: ServerPolicyInput<'_>) -> culprit_model::IndexState {
    culprit_model::IndexState::Invalid
}

pub fn is_large_value_column_type(data_type: &str) -> bool {
    let lower = data_type.to_ascii_lowercase();
    matches!(lower.as_str(), "text" | "bytea" | "json" | "jsonb" | "xml" | "varchar" | "character varying")
}

pub fn many_keys_phrase(verb: &str) -> String {
    t!("queries.many_keys.postgres", verb = culprit_model::format::name(verb))
}

pub fn sequence_allocation_advice(_: ServerPolicyInput<'_>) -> SequenceAllocationAdvice {
    SequenceAllocationAdvice::CounterSequence(t!("check.chatty_query.sequence.postgres"))
}

pub fn hide_index(_: ServerPolicyInput<'_>, _: &str, _: &str, _: &str) -> Option<culprit_model::AdviceSql> {
    None
}

pub fn supports_online_rebuild(_: ServerPolicyInput<'_>) -> bool {
    false
}

pub fn force_plan_sql(_: &str, _: &str) -> Option<culprit_model::AdviceSql> {
    None
}

pub fn fk_type_affinity(_: &str) -> Option<&'static str> {
    None
}

pub const REDACT_TEMPLATE_LEADS: &[&str] =
    &["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "MERGE", "VALUES", "TABLE", "CALL"];

pub const REDACT_DDL_MODIFIERS: &[&str] =
    &["OR REPLACE", "TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL", "LOCAL", "UNIQUE", "RECURSIVE", "CONSTRAINT", "EVENT"];

pub const REDACT_DEFINITION_KINDS: &[&str] =
    &["FUNCTION", "PROCEDURE", "TRIGGER", "DATABASE", "SCHEMA", "USER", "ROLE", "EXTENSION", "SERVER", "TABLESPACE"];

pub const REDACT_EXPLAIN_FORMS: &[&[&str]] = &[&["ANALYZE", "VERBOSE"], &["ANALYZE"], &["VERBOSE"], &[]];

pub const REDACT_EXPLAIN_PAREN_OPTIONS: &[&str] = &[
    "ANALYZE",
    "VERBOSE",
    "COSTS",
    "SETTINGS",
    "GENERIC_PLAN",
    "BUFFERS",
    "SERIALIZE",
    "WAL",
    "TIMING",
    "SUMMARY",
    "MEMORY",
    "FORMAT",
];

pub const REDACT_KNOWN_NON_TEMPLATE_LEADS: &[&[&str]] = &[
    &["ALTER", "SYSTEM"],
    &["CREATE"],
    &["ALTER"],
    &["DROP"],
    &["EXPLAIN"],
    &["SET"],
    &["RESET"],
    &["SHOW"],
    &["COPY"],
    &["CALL"],
    &["DO"],
    &["EXECUTE"],
    &["PREPARE"],
    &["PREPARE", "TRANSACTION"],
    &["DEALLOCATE"],
    &["GRANT"],
    &["REVOKE"],
    &["VACUUM"],
    &["ANALYZE"],
    &["REINDEX"],
    &["CLUSTER"],
    &["TRUNCATE"],
    &["BEGIN"],
    &["BEGIN", "WORK"],
    &["BEGIN", "TRANSACTION"],
    &["START"],
    &["START", "TRANSACTION"],
    &["COMMIT"],
    &["COMMIT", "WORK"],
    &["COMMIT", "TRANSACTION"],
    &["COMMIT", "AND", "CHAIN"],
    &["COMMIT", "PREPARED"],
    &["END"],
    &["END", "WORK"],
    &["END", "TRANSACTION"],
    &["ROLLBACK"],
    &["ROLLBACK", "WORK"],
    &["ROLLBACK", "TRANSACTION"],
    &["ROLLBACK", "AND", "CHAIN"],
    &["ROLLBACK", "PREPARED"],
    &["ROLLBACK", "TO"],
    &["ROLLBACK", "TO", "SAVEPOINT"],
    &["ABORT"],
    &["ABORT", "WORK"],
    &["ABORT", "TRANSACTION"],
    &["SAVEPOINT"],
    &["RELEASE"],
    &["RELEASE", "SAVEPOINT"],
    &["LOCK"],
    &["LISTEN"],
    &["NOTIFY"],
    &["UNLISTEN"],
    &["DISCARD"],
    &["CHECKPOINT"],
    &["COMMENT"],
    &["REFRESH"],
    &["SECURITY"],
    &["IMPORT"],
    &["FETCH"],
    &["MOVE"],
    &["CLOSE"],
    &["DECLARE"],
];

pub const REDACT_CUT_CLAUSES: &[culprit_model::dialect::RedactCutClause] = &[
    culprit_model::dialect::RedactCutClause::depth_zero(&["FROM", "STDIN"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["FROM", "PROGRAM"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["TO", "PROGRAM"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["OWNER", "TO"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["AUTHORIZATION"]),
    culprit_model::dialect::RedactCutClause::any_depth(&["PASSWORD"]),
    culprit_model::dialect::RedactCutClause::any_depth_paren(&["OPTIONS"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["SERVER"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["TABLESPACE"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["AS", "EXECUTE"]),
    culprit_model::dialect::RedactCutClause::depth_zero(&["EXECUTE", "AS"]),
];

pub const REDACT_EXTERNAL_RELATION_FUNCTIONS: &[&str] = &["dblink*"];

pub const REDACT_PARAMETER_MARKERS: &[&str] = &["?", "$N"];

pub const REDACT_PATTERN_OPERATORS: &[&str] = &["LIKE", "ILIKE", "~~", "~~*", "!~~", "!~~*"];

#[cfg(feature = "native-profile")]
pub fn scoped_signal_label(_: &str, _: culprit_model::SignalScope) -> Option<culprit_model::i18n::Message> {
    None
}

const PUBLIC_LOCK_EVENTS: &[&str] = &[
    "relation",
    "extend",
    "page",
    "tuple",
    "transactionid",
    "virtualxid",
    "speculative token",
    "object",
    "userlock",
    "advisory",
    "frozenid",
    "applytransaction",
];

pub const MAINTENANCE_COMMANDS: &[&str] = &[
    "VACUUM",
    "VACUUM FULL",
    "ANALYZE",
    "CLUSTER",
    "CREATE INDEX",
    "CREATE INDEX CONCURRENTLY",
    "REINDEX",
    "REINDEX CONCURRENTLY",
    "COPY FROM",
    "COPY TO",
    "BASE BACKUP",
];

pub const MAINTENANCE_PHASES: &[&str] = &[
    "initializing",
    "scanning heap",
    "vacuuming indexes",
    "vacuuming heap",
    "cleaning up indexes",
    "truncating heap",
    "performing final cleanup",
    "acquiring sample rows",
    "acquiring inherited sample rows",
    "computing statistics",
    "computing extended statistics",
    "finalizing analyze",
    "seq scanning heap",
    "index scanning heap",
    "sorting tuples",
    "writing new heap",
    "swapping relation files",
    "rebuilding index",
    "waiting for writers before build",
    "building index",
    "building index: initializing",
    "building index: scanning table",
    "building index: sorting live tuples",
    "building index: loading tuples in tree",
    "waiting for writers before validation",
    "index validation: scanning index",
    "index validation: sorting tuples",
    "index validation: scanning table",
    "waiting for old snapshots",
    "waiting for readers before marking dead",
    "waiting for readers before dropping",
    "waiting for checkpoint to finish",
    "estimating backup size",
    "streaming database files",
    "waiting for wal archiving to finish",
    "transferring wal files",
    "backfilling",
];

/// Closed built-in PostgreSQL / YSQL PascalCase wait-event identifier (`ClientWrite`, `DataFileRead`, `WALWrite`).
pub fn is_pascal_wait_event(event: &str) -> bool {
    !event.is_empty()
        && event.len() <= 48
        && event.as_bytes()[0].is_ascii_uppercase()
        && event.bytes().all(|b| b.is_ascii_alphanumeric())
        && event.bytes().any(|b| b.is_ascii_lowercase())
}

/// Closed PostgreSQL `wait_event_type: wait_event` validator that withholds custom extension tranches and object names.
pub fn is_public_progress_wait(wait: &str) -> bool {
    let Some((kind, event)) = wait.split_once(": ") else {
        return false;
    };
    match kind {
        "Lock" => PUBLIC_LOCK_EVENTS.contains(&event),
        "Activity" | "Buffer" | "BufferPin" | "Client" | "IO" | "IPC" | "LWLock" | "Timeout" => {
            is_pascal_wait_event(event)
        }
        _ => false,
    }
}

/// Closed PostgreSQL `pg_stat_progress_*` phase validator (`<COMMAND>: <phase>` or `<phase>`).
pub fn is_public_maintenance_phase(phase: &str) -> bool {
    if MAINTENANCE_PHASES.contains(&phase) {
        return true;
    }
    let Some((command, step)) = phase.split_once(": ") else {
        return false;
    };
    MAINTENANCE_COMMANDS.contains(&command) && MAINTENANCE_PHASES.contains(&step)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_advisory_lock_can_belong_to_the_session() {
        assert!(lock_can_belong_to_session(Some("Lock: advisory"), None));
        assert!(lock_can_belong_to_session(None, Some("advisory")));
        for (wait, resource) in
            [(Some("Lock: transactionid"), Some("transactionid")), (Some("Lock"), None), (None, None)]
        {
            assert!(!lock_can_belong_to_session(wait, resource), "{wait:?}");
        }
    }

    #[test]
    fn tls_keeps_raw_allow_alias_and_verified_remote_default() {
        assert_eq!(TLS.default_mode, "verify-full");
        assert_eq!(TLS.local_default_mode, "prefer");
        let prefer = TLS.modes.iter().find(|mode| mode.value == "prefer").unwrap();
        assert_eq!(prefer.raw_aliases, &["allow"]);
        let full = TLS.modes.iter().find(|mode| mode.value == "verify-full").unwrap();
        assert_eq!((full.verifies_identity, full.verifies_chain, full.allows_plaintext), (true, false, false));
        let ca = TLS.modes.iter().find(|mode| mode.value == "verify-ca").unwrap();
        assert_eq!((ca.verifies_identity, ca.verifies_chain, ca.allows_plaintext), (false, true, false));
    }

    #[test]
    fn numeric_widening_preserves_scale_and_never_narrows_precision() {
        for (old, new, expected) in [(8, 12, true), (8, 8, true), (8, 7, false)] {
            assert_eq!(
                metadata_only_type_widening("numeric", Some((old, Some(2))), "numeric", Some((new, Some(2)))),
                expected
            );
        }
        assert!(!metadata_only_type_widening("numeric", Some((8, Some(2))), "numeric", Some((12, Some(3)))));
    }

    #[test]
    fn quote_refuses_an_empty_identifier() {
        assert_eq!(quote("", &[]), Err(culprit_model::dialect::EmptyIdentifier));
        assert_eq!(quote("public", &[]).unwrap(), "public");
        assert_eq!(quote("select", &["select"]).unwrap(), "\"select\"");
        assert_eq!(quote("a\"b", &[]).unwrap(), "\"a\"\"b\"");
    }

    #[cfg(feature = "native-profile")]
    #[test]
    fn maintenance_classification_requires_a_reindex_target() {
        assert_eq!(
            classify_maintenance(&[Token::Word("REINDEX"), Token::Word("INDEX"), Token::Word("by_time")]).unwrap(),
            Some(MaintenanceKind::IndexReindex)
        );
        assert!(classify_maintenance(&[Token::Word("REINDEX"), Token::Word("INDEX")]).is_err());
    }
}
