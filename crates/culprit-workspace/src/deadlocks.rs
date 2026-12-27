//! Link native deadlock fixes to findings in the latest report. Parsing is owned by culprit-plans.
use culprit_core::Report;
use culprit_model::deadlock::DeadlockReport;

/// Keep a fix's finding link only when the latest report has that finding, so links never lead nowhere.
pub fn link_findings(report: &mut DeadlockReport, latest: Option<&Report>) {
    for d in &mut report.deadlocks {
        for fix in &mut d.fixes {
            if let Some(id) = fix.finding.as_deref()
                && !latest.is_some_and(|r| r.findings.iter().any(|f| f.id == id))
            {
                fix.finding = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder};

    fn process(id: &str, session: &str, victim: bool) -> DeadlockProcess {
        DeadlockProcess {
            id: id.into(),
            session: Some(session.into()),
            victim,
            database: Some("shop".into()),
            ..Default::default()
        }
    }

    fn who_ran_what(first: &str, second: &str) -> Deadlock {
        let lock = |id: &str, holder: &str, waiter: &str| DeadlockResource {
            id: id.into(),
            kind: "transaction".into(),
            object: None,
            index: None,
            holders: vec![LockHolder { process: holder.into(), mode: Some("X".into()) }],
            waiters: vec![LockHolder { process: waiter.into(), mode: Some("X".into()) }],
        };
        let mut a = process("p1", "539", true);
        a.statement = Some(first.into());
        let mut b = process("p2", "545", false);
        b.statement = Some(second.into());
        Deadlock::new(
            "pasted",
            Some("2026-10-25T03:30:00Z".into()),
            vec![a, b],
            vec![lock("r1", "p1", "p2"), lock("r2", "p2", "p1")],
        )
    }

    #[test]
    fn a_saved_deadlock_keeps_its_id_also_when_its_source_has_it_twice() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let graph = who_ran_what("SELECT 1", "SELECT 2");
        let mut event = culprit_protocol::DeadlockEvent {
            position: culprit_model::plan::digest(b"position"),
            file_id: culprit_model::plan::digest(b"file"),
            file_offset: "23".into(),
            graph_ordinal: 0,
            at: graph.at.unwrap(),
            processes: graph.processes,
            resources: graph.resources,
            pattern: graph.pattern,
        };
        let project = |event: &culprit_protocol::DeadlockEvent| {
            event.graph("system_health", culprit_model::MeasurementScope::Unknown, owner)
        };
        let first = project(&event).unwrap();
        assert_eq!(first.id, event.position);
        event.redact_in(owner.spec());
        let again = project(&event).unwrap();
        assert_eq!(again.id, first.id);
        assert_eq!(again.processes, first.processes);
        assert_eq!(again.resources, first.resources);
        event.graph_ordinal += 1;
        assert_eq!(project(&event).unwrap().id, first.id);
        event.position = "PRIVATE_malformed".into();
        assert!(project(&event).is_err());
    }
}
