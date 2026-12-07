//! Deadlocks, explained: the processes and locks in the cycle, which pattern it is, and the fixes that make it go away.
//! Engines parse their own formats (SQL Server deadlock XML, InnoDB status, Postgres log lines) into this model;
//! `classify_in` names the pattern and writes the plain-language story.

pub use crate::plan::deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockPolicy, DeadlockProcess, DeadlockReport,
    DeadlockResource, LockHolder, classify_for, redact_processes_for_grammar,
};

pub fn redact_in(deadlock: &mut Deadlock, profile: &crate::Profile) {
    redact_processes_for_grammar(&mut deadlock.processes, profile.grammar());
    classify_in(profile, deadlock);
    for fix in &mut deadlock.fixes {
        fix.sql = fix
            .sql
            .as_ref()
            .and_then(|sql| sql.redact(crate::AdviceDisclosure::Redacted, profile.dialect(), profile.grammar()).ok());
    }
}

pub fn classify_in(profile: &crate::Profile, deadlock: &mut Deadlock) {
    let syntax = profile.dialect().advice_syntax();
    classify_for(
        DeadlockPolicy {
            key_lookup_uses_rcsi: profile.deadlock_key_lookup_uses_rcsi(),
            write_lock_hint_sql: syntax.and_then(|s| s.deadlock_write_lock_hint),
            rcsi_sql: syntax.and_then(|s| s.deadlock_rcsi),
            retry_detail: profile.deadlock_retry_detail(),
        },
        deadlock,
    );
}

#[cfg(test)]
mod tests {
    use super::{Deadlock, DeadlockProcess, DeadlockReport};
    use crate::MeasurementScope;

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
}
