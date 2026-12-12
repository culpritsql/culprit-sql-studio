//! Compact views for the `blocking` and `deadlocks` tools. Database text (statements, names) is returned as data.

use std::collections::BTreeMap;

use culprit_core::{BlockNode, DeadlockReport, LiveState, ResolvedEngine};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_workspace::presentation::{
    disclosure::sanitize_relation_identifier,
    mask::{IdentityMasker, mask_finding_id_str},
};
use serde_json::{Value, json};

const SQL_CLIP: usize = 300;

fn clip(sql: &str, policy: SqlDisclosure) -> String {
    let template = policy.sql(sql);
    let bounded = culprit_workspace::presentation::statement::bounded_template(&template, policy, SQL_CLIP);
    bounded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn round(v: f64) -> f64 {
    v.round()
}

fn node(n: &BlockNode, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let s = n.context.as_ref();
    json!({
        "session": masker.mask_if(policy, SensitiveKind::SessionId, &n.session),
        "state": s.map(|s| s.state.clone()),
        "user": masker.mask_opt(policy, SensitiveKind::LoginName, s.and_then(|s| s.user.as_deref())),
        "host": masker.mask_opt(policy, SensitiveKind::HostEndpoint, s.and_then(|s| s.host.as_deref())),
        "application": masker.mask_opt(policy, SensitiveKind::NativeIdentity, s.and_then(|s| s.application.as_deref())),
        "waits_for": masker.mask_opt(policy, SensitiveKind::SessionId, n.waits_for.as_deref()),
        "wait_type": s.and_then(|s| s.wait.clone()),
        "wait_ms": s.and_then(|s| s.wait_ms).map(round),
        "elapsed_ms": s.and_then(|s| s.elapsed_ms).map(round),
        "transaction_ms": s.and_then(|s| s.transaction_ms).map(round),
        "sql": s.and_then(|s| s.sql.as_deref()).map(|sql| clip(sql, policy)),
        "maintenance": s.and_then(|s| s.maintenance),
        "blocks": n.children.iter().map(|child| node(child, policy, masker)).collect::<Vec<_>>(),
    })
}

pub fn blocking(live: &LiveState, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    let incomplete = live.blocking_incomplete();
    let chains: Vec<_> = live
        .blocking
        .as_ref()
        .into_iter()
        .flat_map(|blocking| &blocking.chains)
        .map(|c| {
            json!({
                "head": masker.mask_if(policy, SensitiveKind::SessionId, &c.head),
                "head_kind": c.head_kind,
                "headline": policy.opaque(&c.headline),
                "advice": policy.opaque(&c.advice),
                "waiters": c.waiters,
                "longest_wait_ms": c.longest_wait_ms.map(round),
                "tree": node(&c.tree, policy, masker),
            })
        })
        .collect();
    let notes: Vec<_> = live.notes.iter().map(|note| policy.opaque(note)).collect();
    let mut response = json!({
        "taken_at": live.taken_at,
        "waiting": live.blocking.as_ref().map_or(0, |blocking| blocking.waiting),
        "chains": chains,
        "incomplete": incomplete,
        "notes": notes,
    });
    if live.blocking.is_none() {
        response["summary"] = json!(if incomplete {
            culprit_core::t!("cli.blocking.incomplete")
        } else {
            "Nothing is blocked.".to_string()
        });
    }
    response
}

fn sanitize_deadlock_source(raw: &str, policy: SqlDisclosure) -> &str {
    if policy.allows_original() || raw.is_empty() {
        return raw;
    }
    const ALLOWED: &[&str] = &[
        "system_health",
        "system_health event files",
        "Database-scoped deadlock event session",
        "InnoDB status",
        "pg_stat_database",
        "ring_buffer",
        "event_file",
        "deadlock_history",
        "telemetry",
        "supplied-extended-events-xel",
        "pasted",
    ];
    ALLOWED.iter().copied().find(|&known| raw == known).unwrap_or(culprit_model::REDACTED_PLACEHOLDER)
}

fn sanitize_isolation(raw: &str, policy: SqlDisclosure) -> &str {
    if policy.allows_original() || raw.is_empty() {
        return raw;
    }
    let trimmed = raw.trim();
    const ALLOWED: &[&str] = &[
        "read uncommitted",
        "read committed",
        "repeatable read",
        "serializable",
        "snapshot",
        "chaos",
        "unspecified",
        "read_uncommitted",
        "read_committed",
        "repeatable_read",
    ];
    ALLOWED
        .iter()
        .copied()
        .find(|&known| trimmed.eq_ignore_ascii_case(known))
        .unwrap_or(culprit_model::REDACTED_PLACEHOLDER)
}

fn sanitize_resource_kind(raw: &str, policy: SqlDisclosure) -> &str {
    if policy.allows_original() || raw.is_empty() {
        return raw;
    }
    let trimmed = raw.trim();
    const ALLOWED: &[&str] = &[
        "keylock",
        "pagelock",
        "ridlock",
        "objectlock",
        "hoblock",
        "hobtlock",
        "allocationunitlock",
        "extentlock",
        "databaselock",
        "filelock",
        "metadatalock",
        "applicationlock",
        "exchangeevent",
        "threadpool",
        "memorynode",
        "buildclr",
        "subresource",
        "RECORD",
        "TABLE",
        "auto-inc",
        "relation",
        "extend",
        "frozenid",
        "page",
        "tuple",
        "transaction",
        "transactionid",
        "virtualxid",
        "spectokentuple",
        "object",
        "userlock",
        "advisory",
        "applytransaction",
    ];
    ALLOWED
        .iter()
        .copied()
        .find(|&known| trimmed.eq_ignore_ascii_case(known))
        .unwrap_or(culprit_model::REDACTED_PLACEHOLDER)
}

fn sanitize_lock_mode(raw: &str, policy: SqlDisclosure) -> &str {
    if policy.allows_original() || raw.is_empty() {
        return raw;
    }
    let trimmed = raw.trim();
    const EXACT: &[&str] = &[
        "S",
        "U",
        "X",
        "IS",
        "IU",
        "IX",
        "SIU",
        "SIX",
        "UIX",
        "Sch-S",
        "Sch-M",
        "BU",
        "RangeS-S",
        "RangeS-U",
        "RangeI-N",
        "RangeI-S",
        "RangeI-U",
        "RangeI-X",
        "RangeX-S",
        "RangeX-U",
        "RangeX-X",
        "NL",
        "Wait",
        "AUTO-INC",
        "AI",
        "AccessShareLock",
        "RowShareLock",
        "RowExclusiveLock",
        "ShareUpdateExclusiveLock",
        "ShareLock",
        "ShareRowExclusiveLock",
        "ExclusiveLock",
        "AccessExclusiveLock",
        "SIReadLock",
        "S (row)",
        "X (row)",
        "IS (row)",
        "IX (row)",
        "AUTO-INC (row)",
        "AI (row)",
        "S (gap)",
        "X (gap)",
        "IS (gap)",
        "IX (gap)",
        "AUTO-INC (gap)",
        "AI (gap)",
        "S (row and gap)",
        "X (row and gap)",
        "IS (row and gap)",
        "IX (row and gap)",
        "AUTO-INC (row and gap)",
        "AI (row and gap)",
        "S (insert intention)",
        "X (insert intention)",
        "IS (insert intention)",
        "IX (insert intention)",
        "AUTO-INC (insert intention)",
        "AI (insert intention)",
    ];
    EXACT
        .iter()
        .copied()
        .find(|&known| trimmed.eq_ignore_ascii_case(known))
        .unwrap_or(culprit_model::REDACTED_PLACEHOLDER)
}

/// A static collection sentence stays readable. A parser appendix and any other prose do not.
fn publish_deadlock_note<'a>(
    note: &'a str,
    policy: SqlDisclosure,
    keeps_collection_sentence: fn(&str) -> bool,
) -> &'a str {
    if policy.allows_original() {
        return note;
    }
    let recovery = note.lines().next().unwrap_or("");
    if keeps_collection_sentence(recovery) {
        return recovery;
    }
    policy.opaque(note)
}

pub fn deadlocks(
    report: &DeadlockReport,
    engine: ResolvedEngine,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    known_findings: Option<&BTreeMap<String, String>>,
) -> culprit_core::Result<Value> {
    if policy.owner() != &engine.id() {
        return Err(culprit_core::Error::invalid(culprit_core::t!("collection.invalid_source")));
    }
    let database_scope = report.has_database_scope();
    let grammar = engine.grammar();
    let keep_parts = usize::from(engine.spec().plan.plan_ident_keep_parts.max(1));
    let sanitize_object = |raw: &str| {
        if policy.allows_original() {
            raw.to_owned()
        } else {
            sanitize_relation_identifier(raw, grammar, 4, keep_parts)
        }
    };
    let sanitize_index = |raw: &str| {
        if policy.allows_original() { raw.to_owned() } else { sanitize_relation_identifier(raw, grammar, 4, 1) }
    };
    let graphs = report
        .deadlocks
        .iter()
        .take(20)
        .map(|d| -> culprit_core::Result<Value> {
            let fixes = d.present_fixes(policy.advice_presentation())?;
            Ok(json!({
                "id": masker.mask_if(policy, SensitiveKind::NativeIdentity, &d.id),
                "at": d.at,
                "pattern": d.pattern,
                "objects": d.objects.iter().map(|obj| sanitize_object(obj)).collect::<Vec<_>>(),
                "headline": policy.opaque(&d.headline),
                "explanation": policy.opaque(&d.explanation),
                "processes": d.processes.iter().map(|p| json!({
                    "session": masker.mask_opt(policy, SensitiveKind::SessionId, p.session.as_deref()),
                    "rolled_back": p.victim,
                    "application": masker.mask_opt(policy, SensitiveKind::NativeIdentity, p.application.as_deref()),
                    "login": masker.mask_opt(policy, SensitiveKind::LoginName, p.login.as_deref()),
                    "isolation": p.isolation.as_deref().map(|iso| sanitize_isolation(iso, policy)),
                    "statement": p.statement.as_deref().map(|sql| clip(sql, policy)),
                })).collect::<Vec<_>>(),
                "locks": d.resources.iter().map(|r| json!({
                    "kind": sanitize_resource_kind(&r.kind, policy),
                    "object": r.object.as_deref().map(sanitize_object),
                    "index": r.index.as_deref().map(sanitize_index),
                    "held_by": r.holders.iter().map(|h| json!({
                        "process": masker.mask_if(policy, SensitiveKind::SessionId, &h.process),
                        "mode": h.mode.as_deref().map(|mode| sanitize_lock_mode(mode, policy)),
                    })).collect::<Vec<_>>(),
                    "wanted_by": r.waiters.iter().map(|h| json!({
                        "process": masker.mask_if(policy, SensitiveKind::SessionId, &h.process),
                        "mode": h.mode.as_deref().map(|mode| sanitize_lock_mode(mode, policy)),
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "fixes": fixes.into_iter().map(|(fix, sql)| json!({
                    "title": policy.opaque(&fix.title),
                    "detail": policy.opaque(&fix.detail),
                    "sql": sql,
                    "finding": fix.finding.as_deref().map(|id| mask_finding_id_str(id, policy, masker, known_findings)),
                    "kind": fix.kind,
                })).collect::<Vec<_>>(),
            }))
        })
        .collect::<culprit_core::Result<Vec<_>>>()?;
    Ok(json!({
        "source": sanitize_deadlock_source(&report.source, policy),
        "scope": report.scope,
        "since_hours": report.since_hours,
        "count": database_scope.then_some(report.deadlocks.len()),
        "counted": report.counted.filter(|_| database_scope),
        "counted_since": report.counted_since.as_ref().filter(|_| database_scope),
        "history": {
            "graph_count": report.deadlocks.len(),
            "counted": report.counted,
            "counted_since": report.counted_since,
        },
        "database_scope_note": (!database_scope).then(|| culprit_core::t!("evidence.deadlocks.database_scope")),
        "note": report.note.as_deref().map(|note| {
            publish_deadlock_note(note, policy, engine.spec().plan.keeps_deadlock_collection_sentence)
        }),
        "deadlocks": graphs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> ResolvedEngine {
        culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::POSTGRES).unwrap()
    }

    fn test_policy() -> SqlDisclosure {
        SqlDisclosure::redacted(test_engine())
    }

    fn granted_policy() -> SqlDisclosure {
        struct Granted;
        impl culprit_model::disclosure::QueryAccess for Granted {
            fn allows_original_sql(&self, _: &culprit_core::EngineId) -> bool {
                true
            }
        }
        SqlDisclosure::at_publication(test_engine(), &Granted)
    }

    #[test]
    fn clipped_statements_keep_whole_tokens_in_both_disclosures() {
        let sql = format!("SELECT {}\"SPLIT_IDENTIFIER_{}\" FROM reports", "a, ".repeat(94), "z".repeat(90));
        for policy in [granted_policy(), test_policy()] {
            let preview = clip(&sql, policy);
            assert!(preview.starts_with("SELECT a, "));
            assert!(preview.ends_with('…'));
            assert!(!preview.contains("SPLIT"));
            assert!(preview.chars().count() <= SQL_CLIP);
        }
    }

    #[test]
    fn invalid_or_misowned_advice_refuses_the_whole_deadlock_response() {
        use culprit_core::deadlock::{Deadlock, DeadlockFix, classify_in};
        use culprit_model::{AdviceIdentifierQuote, AdviceSql};

        let engine = test_engine();
        let other = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap();
        let masker = IdentityMasker::unstamped();
        let graph = |owner: Option<ResolvedEngine>, name: &str| {
            let mut d = Deadlock::new("pasted", None, vec![], vec![]);
            if let Some(owner) = owner {
                classify_in(owner.spec(), &mut d);
            }
            let mut builder = AdviceSql::builder();
            builder.schema_object(name, AdviceIdentifierQuote::Engine);
            d.fixes.push(DeadlockFix {
                title: "title".into(),
                detail: "detail".into(),
                sql: Some(builder.build()),
                finding: None,
                kind: None,
                messages: Default::default(),
            });
            d
        };
        for policy in [granted_policy(), test_policy()] {
            let mut report = DeadlockReport { deadlocks: vec![graph(Some(engine), "orders")], ..Default::default() };
            let presented = deadlocks(&report, engine, policy, &masker, None).unwrap();
            assert!(
                presented["deadlocks"][0]["fixes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|fix| { fix["sql"].as_str().is_some_and(|sql| sql.contains("orders")) })
            );
            assert!(deadlocks(&report, other, policy, &masker, None).is_err());
            for refused in [graph(Some(engine), ""), graph(Some(other), "orders"), graph(None, "orders")] {
                report.deadlocks.push(refused);
                assert!(deadlocks(&report, engine, policy, &masker, None).is_err());
                assert!(culprit_model::present_json_value(&report, policy.advice_presentation()).is_err());
                report.deadlocks.pop();
            }
        }
    }

    #[test]
    fn shared_and_unresolved_deadlock_history_never_becomes_a_database_count() {
        use culprit_core::{Deadlock, MeasurementScope};

        let engine = test_engine();
        let masker = IdentityMasker::unstamped();
        for scope in [
            None,
            Some(MeasurementScope::Server),
            Some(MeasurementScope::Pool),
            Some(MeasurementScope::Node),
            Some(MeasurementScope::Cluster),
            Some(MeasurementScope::Session),
            Some(MeasurementScope::File),
            Some(MeasurementScope::Unknown),
        ] {
            for graphs in [vec![], vec![Deadlock::new("original event", None, vec![], vec![])]] {
                let report = DeadlockReport {
                    scope,
                    source: "pg_stat_database".into(),
                    deadlocks: graphs,
                    counted: Some(72.0),
                    counted_since: Some("2026-11-01T00:00:00Z".into()),
                    note: Some("Original source limitation".into()),
                    ..Default::default()
                };
                for (policy, expected_note) in [(granted_policy(), "Original source limitation"), (test_policy(), "…")]
                {
                    let response = deadlocks(&report, engine, policy, &masker, None).unwrap();
                    assert_eq!(response["scope"], json!(scope));
                    for field in ["count", "counted", "counted_since"] {
                        assert!(response[field].is_null(), "unqualified database {field}");
                    }
                    assert_eq!(response["history"]["graph_count"], report.deadlocks.len());
                    assert_eq!(response["history"]["counted"], 72.0);
                    assert_eq!(response["history"]["counted_since"], "2026-11-01T00:00:00Z");
                    assert_eq!(response["deadlocks"].as_array().unwrap().len(), report.deadlocks.len());
                    assert_eq!(response["note"], expected_note);
                    assert!(response["database_scope_note"].as_str().is_some_and(|note| !note.is_empty()));
                }
            }
        }
    }

    #[test]
    fn stats_keeps_a_static_deadlock_collection_sentence_and_drops_a_parser_appendix() {
        let sentence = culprit_core::t!("provider.mssql.deadlocks.configured_file_unavailable");
        let report = DeadlockReport {
            note: Some(format!("{sentence}\n<marker-plan>")),
            source: "system_health event files".into(),
            ..Default::default()
        };
        let engine = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap();
        let response =
            deadlocks(&report, engine.clone(), SqlDisclosure::redacted(engine), &IdentityMasker::unstamped(), None)
                .unwrap();
        assert_eq!(response["note"], sentence);
        assert!(!response.to_string().contains("marker-plan"));
    }

    #[test]
    fn a_deadlock_collection_sentence_stays_only_for_the_engine_that_owns_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let mssql = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let postgres = roster.require(&culprit_core::engine_ids::POSTGRES).unwrap();
        for sentence in [
            culprit_core::t!("provider.mssql.deadlocks.configured_file_unavailable"),
            culprit_core::t!("provider.mssql.deadlocks.configured_file_recent"),
            culprit_core::t!("provider.mssql.deadlocks.database_session_recent"),
        ] {
            let report = DeadlockReport {
                note: Some(format!("{sentence}\n<marker-plan>")),
                source: "system_health event files".into(),
                ..Default::default()
            };
            let kept =
                deadlocks(&report, mssql.clone(), SqlDisclosure::redacted(mssql), &IdentityMasker::unstamped(), None)
                    .unwrap();
            let withheld = deadlocks(
                &report,
                postgres.clone(),
                SqlDisclosure::redacted(postgres),
                &IdentityMasker::unstamped(),
                None,
            )
            .unwrap();
            assert_eq!(kept["note"], sentence);
            assert_eq!(withheld["note"], "…");
            assert!(!kept.to_string().contains("marker-plan"));
            assert!(!withheld.to_string().contains("marker-plan"));
        }
    }

    #[test]
    fn database_deadlock_counter_keeps_its_native_total_without_inventing_graphs() {
        let report = DeadlockReport {
            scope: Some(culprit_core::MeasurementScope::Database),
            counted: Some(72.0),
            counted_since: Some("2026-11-01T00:00:00Z".into()),
            ..Default::default()
        };
        let response = deadlocks(&report, test_engine(), test_policy(), &IdentityMasker::unstamped(), None).unwrap();
        assert_eq!(response["scope"], "database");
        assert_eq!(response["count"], 0);
        assert_eq!(response["counted"], 72.0);
        assert_eq!(response["counted_since"], "2026-11-01T00:00:00Z");
        assert!(response["deadlocks"].as_array().unwrap().is_empty());
        assert!(response["database_scope_note"].is_null());
    }

    fn live() -> LiveState {
        LiveState {
            activity_census: None,
            session_census: None,
            session_action_route: None,
            taken_at: "2026-11-12T00:00:00Z".into(),
            notes: vec![],
            sessions: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            blocking: None,
        }
    }
    fn session(id: &str, blocked_by: Option<&str>) -> culprit_core::Session {
        serde_json::from_value(json!({"id":id,"state":"waiting","blocked_by":blocked_by,"waiting_on_lock":true}))
            .unwrap()
    }
    #[test]
    fn complete_empty_observation_is_distinct_from_missing_permissions() {
        culprit_core::i18n::scope("en", || {
            let mut live = live();
            let masker = IdentityMasker::unstamped();
            let known = blocking(&live, granted_policy(), &masker);
            assert_eq!(known["incomplete"], false);
            assert_eq!(known["notes"], json!([]));
            assert_eq!(known["summary"], "Nothing is blocked.");
            live.notes.push("Lock permissions are missing.".into());
            let incomplete = blocking(&live, granted_policy(), &masker);
            assert_eq!(incomplete["incomplete"], true);
            assert_eq!(incomplete["notes"], json!(live.notes));
            assert_eq!(incomplete["waiting"], 0);
            assert_ne!(incomplete["summary"], known["summary"]);
        });
    }
    #[test]
    fn an_unresolved_wait_does_not_report_a_healthy_empty_graph() {
        let mut live = live();
        live.sessions.push(session("51", None));
        let response = blocking(&live, granted_policy(), &IdentityMasker::unstamped());
        assert_eq!(response["incomplete"], true);
        assert_ne!(response["summary"], "Nothing is blocked.");
    }
    #[test]
    fn established_chains_keep_partial_coverage_and_notes() {
        let mut live = live();
        live.sessions = vec![session("51", Some("52")), session("52", None)];
        live.notes.push("Other lock owners are not visible.".into());
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap().spec(),
            &live.sessions,
            &[],
            &[],
        );
        let response = blocking(&live, granted_policy(), &IdentityMasker::unstamped());
        assert_eq!(response["waiting"], 1);
        assert_eq!(response["chains"].as_array().unwrap().len(), 1);
        assert_eq!(response["incomplete"], true);
        assert_eq!(response["notes"], json!(live.notes));
    }

    #[test]
    fn blocking_nodes_use_only_projected_context_after_an_independent_session_changes() {
        let mut live = live();
        let mut owner = session("20", None);
        owner.sql = Some("SELECT original_owner".into());
        owner.application = Some("original-program".into());
        live.sessions = vec![owner, session("10", Some("20"))];
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::POSTGRES).unwrap().spec(),
            &live.sessions,
            &[],
            &[],
        );
        live.sessions[0].sql = Some("DELETE FROM replacement_request".into());
        live.sessions[0].application = Some("replacement-program".into());
        let response = blocking(&live, granted_policy(), &IdentityMasker::unstamped());
        let tree = &response["chains"][0]["tree"];
        assert_eq!(tree["sql"], "SELECT original_owner");
        assert_eq!(tree["application"], "original-program");
        assert!(!response.to_string().contains("replacement"));
    }

    #[test]
    fn an_unqualified_intermediate_owner_cannot_recover_client_sql_or_timing_by_id() {
        let mut live = live();
        let mut middle = session("20", Some("30"));
        middle.sql = Some("DELETE FROM stale_owner_request".into());
        middle.application = Some("stale-program".into());
        middle.user = Some("stale-login".into());
        middle.host = Some("stale-host".into());
        middle.transaction_ms = Some(900_000.0);
        let mut waiter = session("10", Some("20"));
        waiter.sql = Some("SELECT qualified_waiter".into());
        live.sessions = vec![session("30", None), middle, waiter];
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::POSTGRES).unwrap().spec(),
            &live.sessions,
            &[],
            &["20".into()],
        );
        let response = blocking(&live, granted_policy(), &IdentityMasker::unstamped());
        let middle = &response["chains"][0]["tree"]["blocks"][0];
        assert_eq!(response["waiting"], 2);
        assert_eq!(middle["session"], "20");
        for field in
            ["state", "user", "host", "application", "wait_type", "wait_ms", "elapsed_ms", "transaction_ms", "sql"]
        {
            assert!(middle[field].is_null(), "unqualified {field} must not attach to the blocking relation");
        }
        assert_eq!(middle["blocks"][0]["session"], "10");
        assert_eq!(middle["blocks"][0]["sql"], "SELECT qualified_waiter");
        assert!(!response.to_string().contains("stale-"));
        assert!(!response.to_string().contains("stale_owner_request"));
        assert_eq!(live.sessions[1].sql.as_deref(), Some("DELETE FROM stale_owner_request"));
    }

    #[test]
    fn deadlocks_strips_database_qualifier_from_index_and_withholds_unknown_source_isolation_kind_and_mode_on_stats() {
        use culprit_core::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder, MeasurementScope};

        let roster = culprit_portable_roster::builtin_roster();
        let masker = IdentityMasker::unstamped();
        struct Granted;
        impl culprit_model::disclosure::QueryAccess for Granted {
            fn allows_original_sql(&self, _: &culprit_core::EngineId) -> bool {
                true
            }
        }

        // 1. R44b-H5: 3-part MSSQL/PG and 2-part MySQL index qualifiers must keep only the leaf index name.
        for (engine_id, raw_index) in [
            (culprit_core::engine_ids::MSSQL, "secret_prod_db.dbo.ix_orders"),
            (culprit_core::engine_ids::POSTGRES, "secret_prod_db.public.ix_orders"),
            (culprit_core::engine_ids::MYSQL, "secret_prod_db.ix_orders"),
        ] {
            let engine = roster.require(&engine_id).unwrap();
            let policy = SqlDisclosure::redacted(engine);
            let mut d = Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess { id: "p1".into(), session: Some("55".into()), ..Default::default() }],
                vec![DeadlockResource {
                    id: "r1".into(),
                    kind: "keylock".into(),
                    object: Some("secret_prod_db.dbo.orders".into()),
                    index: Some(raw_index.into()),
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                    waiters: vec![],
                }],
            );
            d.objects = vec!["secret_prod_db.dbo.orders".into()];
            let report = DeadlockReport {
                scope: Some(MeasurementScope::Database),
                source: "system_health".into(),
                since_hours: 24.0,
                deadlocks: vec![d],
                ..Default::default()
            };
            let redacted = deadlocks(&report, engine, policy, &masker, None).unwrap();
            assert!(
                !redacted.to_string().contains("secret_prod_db"),
                "{engine_id} leaked database qualifier from index `{raw_index}`: {redacted}"
            );
            assert_eq!(redacted["deadlocks"][0]["locks"][0]["index"], "ix_orders", "{engine_id}");
        }

        // 2. R44b-M2: unknown source/isolation/kind/mode are withheld on Stats while closed known engine tokens survive.
        let engine = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let redacted_policy = SqlDisclosure::redacted(engine);
        let granted = SqlDisclosure::at_publication(engine, &Granted);
        let hostile = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "CANARY_SOURCE".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "CANARY_SOURCE",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("CANARY_ISO".into()),
                    ..Default::default()
                }],
                vec![DeadlockResource {
                    id: "r1".into(),
                    kind: "CANARY_KIND".into(),
                    object: Some("dbo.orders".into()),
                    index: Some("ix_orders".into()),
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("CANARY_MODE".into()) }],
                    waiters: vec![LockHolder { process: "p2".into(), mode: Some("CANARY_WAIT_MODE".into()) }],
                }],
            )],
            ..Default::default()
        };
        let on_granted = deadlocks(&hostile, engine, granted, &masker, None).unwrap();
        assert_eq!(on_granted["source"], "CANARY_SOURCE");
        assert_eq!(on_granted["deadlocks"][0]["processes"][0]["isolation"], "CANARY_ISO");
        assert_eq!(on_granted["deadlocks"][0]["locks"][0]["kind"], "CANARY_KIND");
        assert_eq!(on_granted["deadlocks"][0]["locks"][0]["held_by"][0]["mode"], "CANARY_MODE");

        let on_stats = deadlocks(&hostile, engine, redacted_policy, &masker, None).unwrap();
        let serialized = on_stats.to_string();
        for canary in ["CANARY_SOURCE", "CANARY_ISO", "CANARY_KIND", "CANARY_MODE", "CANARY_WAIT_MODE"] {
            assert!(!serialized.contains(canary), "deadlocks on Stats leaked `{canary}`: {serialized}");
        }
        let withheld = culprit_model::REDACTED_PLACEHOLDER;
        assert_eq!(on_stats["source"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["processes"][0]["isolation"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["locks"][0]["kind"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["locks"][0]["held_by"][0]["mode"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["locks"][0]["wanted_by"][0]["mode"], withheld);

        // Positive control: known engine tokens survive on Stats.
        let known = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("read committed".into()),
                    ..Default::default()
                }],
                vec![
                    DeadlockResource {
                        id: "r1".into(),
                        kind: "keylock".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("ix_orders".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                        waiters: vec![LockHolder { process: "p2".into(), mode: Some("AccessExclusiveLock".into()) }],
                    },
                    DeadlockResource {
                        id: "r2".into(),
                        kind: "RECORD".into(),
                        object: Some("orders".into()),
                        index: Some("PRIMARY".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("X (row)".into()) }],
                        waiters: vec![],
                    },
                ],
            )],
            ..Default::default()
        };
        let known_stats = deadlocks(&known, engine, redacted_policy, &masker, None).unwrap();
        assert_eq!(known_stats["source"], "system_health");
        assert_eq!(known_stats["deadlocks"][0]["processes"][0]["isolation"], "read committed");
        assert_eq!(known_stats["deadlocks"][0]["locks"][0]["kind"], "keylock");
        assert_eq!(known_stats["deadlocks"][0]["locks"][0]["held_by"][0]["mode"], "X");
        assert_eq!(known_stats["deadlocks"][0]["locks"][0]["wanted_by"][0]["mode"], "AccessExclusiveLock");
        assert_eq!(known_stats["deadlocks"][0]["locks"][1]["kind"], "RECORD");
        assert_eq!(known_stats["deadlocks"][0]["locks"][1]["held_by"][0]["mode"], "X (row)");
    }

    #[test]
    fn deadlocks_sanitizers_return_canonical_static_tokens_without_raw_whitespace_or_separators() {
        use culprit_core::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder, MeasurementScope};

        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let redacted = SqlDisclosure::redacted(engine);
        let masker = IdentityMasker::unstamped();

        let padded = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("  READ COMMITTED\r\n".into()),
                    ..Default::default()
                }],
                vec![
                    DeadlockResource {
                        id: "r1".into(),
                        kind: "\u{2028}KEYLOCK\n".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("ix_orders".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("  x (row)\r\n".into()) }],
                        waiters: vec![LockHolder {
                            process: "p2".into(),
                            mode: Some("\u{2029}accessexclusivelock\t".into()),
                        }],
                    },
                    DeadlockResource {
                        id: "r2".into(),
                        kind: "\trecord\r\n".into(),
                        object: Some("orders".into()),
                        index: Some("PRIMARY".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some(" s ".into()) }],
                        waiters: vec![],
                    },
                ],
            )],
            ..Default::default()
        };

        let out = deadlocks(&padded, engine, redacted, &masker, None).unwrap();
        assert_eq!(out["deadlocks"][0]["processes"][0]["isolation"], "read committed");
        assert_eq!(out["deadlocks"][0]["locks"][0]["kind"], "keylock");
        assert_eq!(out["deadlocks"][0]["locks"][0]["held_by"][0]["mode"], "X (row)");
        assert_eq!(out["deadlocks"][0]["locks"][0]["wanted_by"][0]["mode"], "AccessExclusiveLock");
        assert_eq!(out["deadlocks"][0]["locks"][1]["kind"], "RECORD");
        assert_eq!(out["deadlocks"][0]["locks"][1]["held_by"][0]["mode"], "S");
        let serialized = out.to_string();
        for forbidden in ["\\r", "\\n", "\\t", "\u{2028}", "\u{2029}"] {
            assert!(!serialized.contains(forbidden), "sanitized deadlock retained `{forbidden}`: {serialized}");
        }
    }
}
