//! Host wire bindings for retained native events.

#[cfg(test)]
mod tests {
    use culprit_model::plan::{
        deadlock::{DeadlockPattern, DeadlockProcess},
        digest,
    };
    use culprit_protocol::DeadlockEvent;

    #[test]
    fn scoped_deadlock_event_redaction_matches_saved_for_each_engine() {
        let mut expected = std::iter::repeat_n(
            r#"DeadlockEvent { position: "ed6328f29f59383652a9175656c8f9b86e543b537afec8294c57de48adfaf0b2", file_id: "44434769a1bae9da9d0a4764cfa54801e226209b4fd26c8d6759810b9435f2ed", file_offset: "1", graph_ordinal: 0, at: "2026-10-11T12:00:00Z", processes: [DeadlockProcess { id: "p1", session: None, victim: false, statement: Some("SELECT '?'"), statement_is_cut: false, query_hash: None, is_only_batch: false, procedure: None, login: Some(ClientName("sample-user")), host: None, application: None, database: None, isolation: None, wait_mode: None, log_used: None }], resources: [], pattern: Cycle }"#,
            6,
        );
        let event = DeadlockEvent {
            position: digest(b"sample-position"),
            file_id: digest(b"sample-file"),
            file_offset: "1".into(),
            graph_ordinal: 0,
            at: "2026-10-11T12:00:00Z".into(),
            processes: vec![DeadlockProcess {
                id: "p1".into(),
                statement: Some("SELECT 'sample'".into()),
                login: Some("sample-user".into()),
                ..Default::default()
            }],
            resources: vec![],
            pattern: DeadlockPattern::Cycle,
        };
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let mut scoped = event.clone();
            scoped.redact_in(owner.spec());
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{owner:?}");
        }
        assert!(expected.next().is_none());
    }
}
