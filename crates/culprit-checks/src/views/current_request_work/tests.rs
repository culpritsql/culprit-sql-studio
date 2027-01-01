use super::*;
use crate::views::activity_fixture::{self, Lock, Session, focus, running};
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};

/// One recorded request, with what the engine says about it.
fn seen(session: &str, says: &str) -> CurrentRequestWorkEntry {
    let point = running(session);
    CurrentRequestWorkEntry {
        observation_key: session.into(),
        observed_at: "2026-11-13T08:00:00Z".into(),
        actor: point.key,
        database: "orders".into(),
        scope: point.scope,
        statement_identity: point.statement_identity.unwrap(),
        statement: point.statement,
        title: says.into(),
        explanation: says.into(),
        metrics: vec![],
        investigation: "Look at it.".into(),
        verify: "Read it again.".into(),
    }
}

/// Otherwise an incident explains its request with the work of another one.
#[test]
fn an_incident_says_what_the_recorded_row_of_its_own_request_says() {
    let rows = [running("52")];
    let asked = focus(&activity_fixture::source(rows.len()), &rows);
    let report = |entries: Vec<CurrentRequestWorkEntry>| CurrentRequestWorkReport {
        source: asked.source.clone(),
        context: NativeReadContext {
            target: asked.target.clone(),
            partition: asked.partition.clone(),
            observed_from: asked.original_observed_at.clone(),
            observed_until: asked.original_observed_at.clone(),
            database_writable: asked.database_writable,
        },
        source_state: culprit_model::SourceState::Collected,
        source_reason: None,
        read_complete: true,
        native_rows: 2,
        observed_rows: 2,
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        title: String::new(),
        summary: String::new(),
        limitations: vec![],
        entries,
    };
    let said = |key: &str| {
        let entries = vec![seen("51", "It loads a file."), seen("52", "It builds an index.")];
        let explanation = incident::<Session, Lock>(report(entries), key, None).unwrap();
        explanation.claims.iter().map(|(_, text)| text.render()).collect::<Vec<_>>()
    };
    assert_eq!(said("52"), ["It builds an index."]);
    assert_eq!(said("51"), ["It loads a file."]);
    assert_eq!(said("53"), Vec::<String>::new(), "no row of the report");
}
