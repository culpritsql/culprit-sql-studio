//! Deadlocks, explained: the processes and locks in the cycle, which pattern it is, and the fixes that make it go away.
//! Engines parse their own formats (SQL Server deadlock XML, InnoDB status, Postgres log lines) into this model;
//! `classify_in` names the pattern and writes the plain-language story.

pub use crate::plan::deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockFixMessages, DeadlockMessages, DeadlockPattern, DeadlockPolicy,
    DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder, classify_for, redact_for,
    redact_processes_and_resources_in,
};

fn policy_for(profile: &crate::Profile) -> DeadlockPolicy {
    let syntax = profile.dialect().advice_syntax();
    DeadlockPolicy {
        owner: Some(profile.id.clone()),
        key_lookup_avoided_by_row_versions: profile.deadlock_key_lookup_avoided_by_row_versions(),
        write_lock_hint_sql: syntax.and_then(|s| s.deadlock_write_lock_hint),
        rcsi_sql: syntax.and_then(|s| s.deadlock_rcsi),
        retry_detail: profile.deadlock_retry_detail_message(),
    }
}

pub fn redact_in(deadlock: &mut Deadlock, profile: &crate::Profile) {
    redact_for(profile, deadlock);
}

pub fn classify_in(profile: &crate::Profile, deadlock: &mut Deadlock) {
    classify_for(policy_for(profile), deadlock);
}

/// A stored deadlock names its database when the engine recorded one. A capture of a single database supports the fix
/// without the name too, so the reader fills it in.
pub fn classify_retained_in(profile: &crate::Profile, deadlock: &mut Deadlock, scope: crate::MeasurementScope) {
    let unnamed = (scope == crate::MeasurementScope::Database).then_some(crate::AdvicePart::UnnamedDatabase);
    let database = crate::plan::deadlock::recorded_database(deadlock).or(unnamed);
    crate::plan::deadlock::classify_with_database(policy_for(profile), deadlock, database);
}

#[cfg(test)]
mod tests {
    use super::{Deadlock, DeadlockProcess, DeadlockReport};
    use crate::MeasurementScope;

    #[test]
    fn graph_order_preserves_original_times_and_delivery_order_for_ties() {
        let graph = |at: &str| Deadlock::new("source", Some(at.into()), vec![], vec![]);
        let second = "2026-03-25T10:00:00Z";
        let equivalent = "2026-03-25T12:00:00+02:00";
        let later = "2026-03-25T10:00:00.000000001Z";
        let mut graphs =
            [graph(second), Deadlock::new("unknown", None, vec![], vec![]), graph(later), graph(equivalent)];
        Deadlock::sort_newest_first(&mut graphs);
        let times: Vec<_> = graphs.iter().map(|graph| graph.at.as_deref()).collect();
        assert_eq!(times, [Some(later), Some(second), Some(equivalent), None]);
    }

    #[test]
    fn deadlock_report_scope_is_required_nullable_and_preserves_unresolved_history() {
        let graph = Deadlock::new("copied database source label", None, vec![], vec![]);
        let report = DeadlockReport { deadlocks: vec![graph], ..Default::default() };
        let mut encoded = serde_json::to_value(&report).unwrap();
        assert!(encoded["scope"].is_null());
        let decoded: DeadlockReport = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, report);
        assert!(!decoded.has_database_scope());
        encoded.as_object_mut().unwrap().remove("scope");
        assert!(serde_json::from_value::<DeadlockReport>(encoded).is_err());
    }

    #[test]
    fn only_native_database_scope_qualifies_database_deadlock_counts() {
        for scope in [
            None,
            Some(MeasurementScope::Pool),
            Some(MeasurementScope::Node),
            Some(MeasurementScope::Cluster),
            Some(MeasurementScope::Server),
            Some(MeasurementScope::Session),
            Some(MeasurementScope::File),
            Some(MeasurementScope::Unknown),
            Some(MeasurementScope::Database),
        ] {
            let report = DeadlockReport { scope, source: "pg_stat_database".into(), ..Default::default() };
            let decoded: DeadlockReport = serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
            assert_eq!(decoded.has_database_scope(), scope == Some(MeasurementScope::Database));
            assert_eq!(decoded.scope, scope);
        }
    }

    fn process(id: &str, session: &str, victim: bool) -> DeadlockProcess {
        DeadlockProcess {
            id: id.into(),
            session: Some(session.into()),
            victim,
            database: Some("shop".into()),
            ..Default::default()
        }
    }

    #[test]
    fn the_same_event_keeps_its_id() {
        let a =
            Deadlock::new("x", Some("t".into()), vec![process("p1", "61", true), process("p2", "64", false)], vec![]);
        let b =
            Deadlock::new("y", Some("t".into()), vec![process("p2", "64", false), process("p1", "61", true)], vec![]);
        assert_eq!(a.id, b.id);
    }

    #[test]
    fn a_saved_deadlock_is_read_without_the_password_in_a_clients_name() {
        let mut saved =
            serde_json::to_value(Deadlock::new("x", None, vec![process("p1", "61", true)], vec![])).unwrap();
        for name in ["login", "host", "application"] {
            saved["processes"][0][name] = "App=orders;Pwd=pa55".into();
        }
        let read: Deadlock = serde_json::from_value(saved).unwrap();
        let process = &read.processes[0];
        for name in [&process.login, &process.host, &process.application] {
            assert_eq!(name.as_deref(), Some("App=orders;Pwd=…"));
        }
    }

    /// R49b-H3: a saved deadlock refuses a field its recorded shape does not declare.
    #[test]
    fn unknown_fields_on_a_deadlock_and_its_recorded_messages_are_refused() {
        use super::{DeadlockFix, DeadlockFixMessages, DeadlockMessages};

        let mut graph = Deadlock::new("pasted", None, vec![], vec![]);
        graph.headline = "Two sessions waited on each other.".into();
        graph.explanation = "Each held a lock the other needed.".into();
        graph.fixes.push(DeadlockFix {
            title: "Retry the victim".into(),
            detail: "The victim can run again.".into(),
            ..Default::default()
        });
        let encoded = serde_json::to_value(&graph).unwrap();
        let decoded: Deadlock = serde_json::from_value(encoded.clone()).expect("known deadlock fields");
        assert_eq!(decoded, graph);

        let mut known = encoded.clone();
        known["messages"] = serde_json::json!({});
        known["fixes"][0]["messages"] = serde_json::json!({});
        let _: Deadlock = serde_json::from_value(known).expect("known message fields");

        let fix_json = serde_json::json!({"title": "Retry the victim", "detail": "The victim can run again."});
        let fix: DeadlockFix = serde_json::from_value(fix_json.clone()).expect("known fix fields");
        assert_eq!(fix.title, "Retry the victim");
        let _: DeadlockMessages = serde_json::from_value(serde_json::json!({})).expect("known deadlock messages");
        let _: DeadlockFixMessages = serde_json::from_value(serde_json::json!({})).expect("known fix messages");

        fn refused<T: std::fmt::Debug>(label: &str, parsed: Result<T, serde_json::Error>) {
            let message = parsed.expect_err(label).to_string();
            assert!(message.contains("unknown field"), "{label}: {message}");
        }

        let mut root = encoded.clone();
        root.as_object_mut().unwrap().insert("injected".into(), serde_json::json!(true));
        refused("deadlock", serde_json::from_value::<Deadlock>(root));

        let mut messages = encoded.clone();
        messages["messages"] = serde_json::json!({"injected": true});
        refused("deadlock messages", serde_json::from_value::<Deadlock>(messages));

        let mut fix_extra = encoded.clone();
        fix_extra["fixes"][0]["injected"] = serde_json::json!(true);
        refused("fix", serde_json::from_value::<Deadlock>(fix_extra));

        let mut fix_messages = encoded.clone();
        fix_messages["fixes"][0]["messages"] = serde_json::json!({"injected": true});
        refused("fix messages", serde_json::from_value::<Deadlock>(fix_messages));

        let mut fix_alone = fix_json;
        fix_alone["injected"] = serde_json::json!(true);
        refused("fix alone", serde_json::from_value::<DeadlockFix>(fix_alone));
        refused(
            "deadlock messages alone",
            serde_json::from_value::<DeadlockMessages>(serde_json::json!({"injected": true})),
        );
        refused(
            "fix messages alone",
            serde_json::from_value::<DeadlockFixMessages>(serde_json::json!({"injected": true})),
        );
    }

    /// R49b-M2: a fix read on its own uses the same recorded-message check as a fix inside a deadlock.
    #[test]
    fn a_fix_read_on_its_own_refuses_a_title_that_does_not_match_its_recorded_message() {
        use super::{DeadlockFix, DeadlockFixMessages};
        use crate::i18n::Message;

        let title = Message::catalog(crate::catalog_key!("core.deadlock.fix.retry.title"), &[]);
        let rendered = title.render();
        let fix = DeadlockFix {
            title: rendered.clone(),
            detail: "The victim can run again.".into(),
            messages: DeadlockFixMessages { title: Some(title), detail: None },
            ..Default::default()
        };
        let encoded = serde_json::to_value(&fix).unwrap();
        let decoded: DeadlockFix = serde_json::from_value(encoded.clone()).expect("matching title");
        assert_eq!(decoded.title, rendered);

        let mut tampered = encoded;
        tampered["title"] = serde_json::json!("not the recorded title");
        let err = serde_json::from_value::<DeadlockFix>(tampered).expect_err("mismatched title");
        assert!(err.to_string().contains("does not match recorded message"), "{err}");
    }

    /// A finding named beside a fix is shared only when it is the one that this kind of fix belongs to.
    #[test]
    fn a_shared_fix_keeps_only_the_finding_of_its_own_kind() {
        use super::{DeadlockFix, DeadlockFixKind};

        let shared = |kind, finding: &str| {
            let mut graph = Deadlock::new("pasted", None, vec![], vec![]);
            graph.fixes.push(DeadlockFix { kind, finding: Some(finding.into()), ..Default::default() });
            super::redact_in(&mut graph, crate::advice_sql::tests::test_engine().spec());
            graph.fixes.remove(0).finding
        };
        let snapshot = "config:read-committed-snapshot";
        assert_eq!(shared(Some(DeadlockFixKind::ReadCommittedSnapshot), snapshot).as_deref(), Some(snapshot));
        for kind in [Some(DeadlockFixKind::ParallelPlan), Some(DeadlockFixKind::Retry), None] {
            assert_eq!(shared(kind, snapshot), None, "{kind:?}");
        }
    }

    /// R49b-L1: a catalog argument the template does not use is not covered by the rendered prose.
    #[test]
    fn a_recorded_message_refuses_an_argument_the_template_does_not_use() {
        use super::{DeadlockFix, DeadlockFixMessages};
        use crate::i18n::{Message, MessageValue};

        let title = Message::catalog(crate::catalog_key!("core.deadlock.fix.retry.title"), &[]);
        let rendered = title.render();
        let detail = Message::catalog(
            crate::catalog_key!("core.deadlock.fix.retry.detail_code"),
            &[("code", MessageValue::Text("1205".into()))],
        );
        let detail_text = detail.render();
        let matching = DeadlockFix {
            title: rendered.clone(),
            detail: detail_text.clone(),
            messages: DeadlockFixMessages { title: Some(title), detail: Some(detail) },
            ..Default::default()
        };
        let decoded: DeadlockFix =
            serde_json::from_value(serde_json::to_value(&matching).unwrap()).expect("declared argument");
        assert_eq!(decoded.title, rendered);
        assert_eq!(decoded.detail, detail_text);

        let smuggled = Message::catalog(
            crate::catalog_key!("core.deadlock.fix.retry.title"),
            &[("smuggled", MessageValue::Text("canary".into()))],
        );
        assert_eq!(smuggled.render(), rendered, "an unused argument does not change the prose");
        let extra = DeadlockFix {
            title: rendered,
            detail: detail_text,
            messages: DeadlockFixMessages { title: Some(smuggled), detail: None },
            ..Default::default()
        };
        let err =
            serde_json::from_value::<DeadlockFix>(serde_json::to_value(&extra).unwrap()).expect_err("unused argument");
        assert!(err.to_string().contains("does not match recorded message"), "{err}");
    }
}
