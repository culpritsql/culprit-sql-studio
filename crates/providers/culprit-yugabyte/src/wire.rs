//! Wire policy for the selected provider.

use culprit_core::{Error, ErrorCode, Plan, PlanKind, ResolvedConnection, ResolvedEngine, Result, t};
use culprit_pgwire_host::{GenericPlan, PlanPolicy, WirePolicy, executor::VirtualIndexes};
use culprit_yugabyte_portable::ID;

pub(crate) static POLICY: WirePolicy = WirePolicy {
    owner: ID,
    statement_suffix: Some(culprit_yugabyte_knowledge::hints::PLAN_HISTORY_SKIP_COMMENT),
    entra_host_refusal,
    plan: PlanPolicy {
        analyze_option: "DIST",
        generic: generic_plan,
        decode: decode_plan,
        withheld: crate::trust::withheld,
    },
};

pub(crate) fn connector(connection: ResolvedConnection<'_>) -> Result<culprit_pgwire_host::Connector> {
    culprit_pgwire_host::Connector::new_in(connection, &POLICY)
}

const MIN_GENERIC_VERSION: u32 = 120_000;

fn generic_plan(version: u32) -> Result<GenericPlan> {
    if version < MIN_GENERIC_VERSION {
        return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
            .with_hint(t!("provider.postgres.error.generic_old_version_hint")));
    }
    Ok(if version >= 160_000 { GenericPlan::Native } else { GenericPlan::PreparedFallback })
}

fn entra_host_refusal() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("provider.yugabyte.error.auth"))
}

pub(crate) fn decode_plan(json: &str, kind: PlanKind, statement: &str, owner: ResolvedEngine) -> Result<Plan> {
    if owner.id() != ID {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
    }
    crate::native_plan::parse(json, kind, Some(statement))
}

pub(crate) static VIRTUAL_INDEXES: VirtualIndexes = VirtualIndexes {
    namespace_sql: "SELECT n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'hypopg'",
    statements: |namespace| {
        let namespace =
            namespace.filter(|name| !name.is_empty() && !name.chars().any(char::is_control)).ok_or_else(|| {
                Error::new(ErrorCode::Unsupported, t!("provider.postgres.error.no_hypopg"))
                    .with_hint(t!("provider.postgres.error.no_hypopg_hint"))
            })?;
        let schema = culprit_yugabyte_portable::PROFILE.dialect().quote(namespace);
        Ok((format!("SELECT {schema}.hypopg_reset()"), format!("SELECT * FROM {schema}.hypopg_create_index($1)")))
    },
    candidate: |statement, grammar| {
        if !culprit_core::sql::creates_index_for_grammar(statement, grammar) {
            return Err(Error::invalid(t!("provider.postgres.error.not_create_index")));
        }
        Ok(strip_concurrently_keyword(statement))
    },
    created: |statement, rows| {
        if rows == 0 {
            return Err(Error::invalid(t!("provider.postgres.error.no_virtual_index", statement = statement)));
        }
        Ok(())
    },
};

fn strip_concurrently_keyword(stmt: &str) -> String {
    let mut cleaned = String::with_capacity(stmt.len());
    let mut chars = stmt.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if !in_single && !in_double {
            if c == '-' && chars.peek() == Some(&'-') {
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        cleaned.push('\n');
                        break;
                    }
                }
                continue;
            }
            if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                cleaned.push(' ');
                continue;
            }
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        }
        cleaned.push(c);
    }
    let words: Vec<&str> = cleaned.split_whitespace().collect();
    if let Some(on_pos) = words.iter().position(|w| w.eq_ignore_ascii_case("ON")) {
        let mut head = Vec::with_capacity(on_pos);
        let mut i = 0;
        while i < on_pos {
            if words[i].eq_ignore_ascii_case("CONCURRENTLY") {
                i += 1;
                continue;
            }
            if words[i].eq_ignore_ascii_case("IF")
                && words.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("NOT"))
                && words.get(i + 2).is_some_and(|w| w.eq_ignore_ascii_case("EXISTS"))
            {
                i += 3;
                continue;
            }
            head.push(words[i]);
            i += 1;
        }
        let on_byte = words[on_pos].as_ptr() as usize - cleaned.as_ptr() as usize;
        return format!("{} {}", head.join(" "), &cleaned[on_byte..]);
    }
    words.into_iter().filter(|w| !w.eq_ignore_ascii_case("CONCURRENTLY")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
#[test]
fn the_extension_receives_create_index_without_unsupported_modifiers() {
    assert_eq!(
        strip_concurrently_keyword("CREATE INDEX CONCURRENTLY idx_orders_user ON public.orders (user_id)"),
        "CREATE INDEX idx_orders_user ON public.orders (user_id)"
    );
    assert_eq!(
        strip_concurrently_keyword(
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
        ),
        "CREATE UNIQUE INDEX idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
    );
}

#[cfg(test)]
#[test]
fn live_explain_uses_its_owner_registration() {
    let owner = crate::fixture_owner();
    let input = r#"[{"Plan":{"Node Type":"Seq Scan", "Relation Name":"orders", "Total Cost":1, "Storage Table Read Requests": 0}}]"#;
    let plan = decode_plan(input, PlanKind::Estimated, "SELECT * FROM orders", owner).unwrap();
    assert_eq!(plan.engine, ID);
    assert_eq!(plan.statement.as_deref(), Some("SELECT * FROM orders"));
    let Some(culprit_portable_roster::AnyNativePlan::Yugabyte(facts)) = plan.native() else {
        panic!("live plan lost its storage measurements");
    };
    assert_eq!(facts.nodes[&plan.root.id].read_requests, Some(0.0));
}

#[cfg(test)]
#[tokio::test]
async fn wire_applies_owner_decoration_once_to_setup_reads_preparation_and_cleanup() {
    use culprit_pgwire::wire_fixture::{Send, capture_sql};
    use culprit_pgwire_host::connect::session_setup;
    let setup = session_setup(culprit_pgwire_host::INTERACTIVE);
    for (operation, sql) in [
        (Send::Batch, setup.as_str()),
        (Send::Monitoring, "SELECT 1"),
        (Send::Prepare, "SELECT $1::integer"),
        (Send::Batch, "ROLLBACK"),
    ] {
        let captured = capture_sql(POLICY.statement_suffix, operation, sql).await;
        if matches!(operation, Send::Monitoring) {
            let digest = culprit_core::telemetry::digest(sql.as_bytes());
            assert!(captured.contains(&format!("/* culprit:monitor */ /* culprit:template:{digest} */")));
        }
        assert!(captured.ends_with("/* __YB_STAT_PLANS_SKIP */ /* culprit */"));
        assert_eq!(captured.matches("__YB_STAT_PLANS_SKIP").count(), 1);
        assert!(captured.starts_with(sql.strip_suffix(culprit_pgwire::rows::TAG).unwrap_or(sql).trim_end()));
    }
}
