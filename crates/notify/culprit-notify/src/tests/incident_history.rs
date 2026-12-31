use super::{
    AlertBatchInput, AlertEvaluationPolicy, AlertEvaluator, AlertTransition, DeduplicationState, DeduplicationStore,
    DurableFileDeduplicationStore, IncidentAlertInput, PendingRouteDelivery, SanitizedAlertEvent, sample_incident,
};

const STAMP: &str = "2026-11-25T12:00:00Z";
const INCIDENTS: [(&str, &str, &str); 2] = [
    ("a|b", "c", "culprit:incident:7fe3cdafdb183f95320fedfdc68536ed"),
    ("a", "b|c", "culprit:incident:2d226b0c2c2d01203533e59efd4aa202"),
];

fn observe(state: &mut DeduplicationState, index: usize, lifecycle: &str) -> Vec<SanitizedAlertEvent> {
    let (target, scope, _) = INCIDENTS[index];
    let incident = IncidentAlertInput {
        target_id: target.into(),
        original_scope_id: scope.into(),
        ..sample_incident("1", lifecycle, STAMP, STAMP)
    };
    let batch = AlertBatchInput { evaluated_at: STAMP.into(), incidents: vec![incident], ..Default::default() };
    AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, state).unwrap()
}

#[test]
fn colliding_incidents_trigger_and_resolve_independently_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    for (index, (_, _, key)) in INCIDENTS.iter().enumerate() {
        let opened = observe(&mut state, index, "active");
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].transition, AlertTransition::Triggered);
        assert_eq!(opened[0].dedup_key, *key);
    }
    store.save(&state).unwrap();
    let mut loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    assert_eq!(loaded.state, state);
    for (index, (_, _, key)) in INCIDENTS.iter().enumerate().rev() {
        assert!(observe(&mut loaded.state, index, "active").is_empty());
        let cleared = observe(&mut loaded.state, index, "resolved");
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].transition, AlertTransition::Resolved);
        assert_eq!(cleared[0].dedup_key, *key);
        assert!(observe(&mut loaded.state, index, "resolved").is_empty());
    }
}

#[test]
fn clearing_an_untracked_incident_cannot_resolve_its_neighbour() {
    let mut state = DeduplicationState::default();
    assert_eq!(observe(&mut state, 0, "active").len(), 1);
    let cleared = observe(&mut state, 1, "resolved");
    assert!(cleared.is_empty(), "cleared {:?}", cleared[0].dedup_key);
    assert_eq!(observe(&mut state, 0, "resolved")[0].dedup_key, INCIDENTS[0].2);
}

#[test]
fn an_incident_that_comes_back_triggers_again_although_it_began_long_ago() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut state = DeduplicationState::default();
    let mut said = |at: &str, lifecycle: &str, until: &str| {
        let incidents = vec![sample_incident("1", lifecycle, "2026-11-25T10:00:00Z", until)];
        let batch = AlertBatchInput { evaluated_at: at.into(), incidents, ..Default::default() };
        let events = evaluator.evaluate(&batch, &mut state).unwrap();
        events.into_iter().map(|event| event.transition).collect::<Vec<_>>()
    };
    let (triggered, resolved) = (vec![AlertTransition::Triggered], vec![AlertTransition::Resolved]);
    assert_eq!(said("2026-11-25T10:01:00Z", "active", "2026-11-25T10:00:30Z"), triggered);
    assert_eq!(said("2026-11-25T13:01:00Z", "resolved", "2026-11-25T13:00:00Z"), resolved);
    assert_eq!(said("2026-11-26T09:01:00Z", "active", "2026-11-26T09:00:00Z"), triggered);
    assert_eq!(said("2026-11-26T09:02:00Z", "active", "2026-11-26T09:01:30Z"), vec![], "once");
    assert_eq!(said("2026-11-26T12:01:00Z", "resolved", "2026-11-26T12:00:00Z"), resolved);
    // The archive was read a week later, so this is old news.
    assert_eq!(said("2026-12-03T12:00:00Z", "active", "2026-11-26T20:00:00Z"), vec![]);
}

/// What the notifier says about a database and its server, which are short of the same thing.
fn joined(state: &mut DeduplicationState, at: &str, incidents: Vec<IncidentAlertInput>) -> Vec<SanitizedAlertEvent> {
    let batch = AlertBatchInput { evaluated_at: at.into(), incidents, ..Default::default() };
    AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, state).unwrap()
}
fn of_the_database(lifecycle: &str, until: &str) -> IncidentAlertInput {
    let ended = lifecycle == "resolved";
    IncidentAlertInput {
        connection_alias: "shop".into(),
        goes_on_in: ended.then(|| "of the server".into()),
        goes_on_at: ended.then(|| "orders-server".into()),
        ..sample_incident("1", lifecycle, "2026-11-25T12:00:00Z", until)
    }
}
fn of_the_server(lifecycle: &str, until: &str) -> IncidentAlertInput {
    IncidentAlertInput {
        connection_alias: "orders-server".into(),
        episode_id: "of the server".into(),
        ..sample_incident("1", lifecycle, "2026-11-25T12:01:00Z", until)
    }
}

#[test]
fn an_incident_that_goes_on_at_its_server_never_counts_as_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    let opened = joined(&mut state, "2026-11-25T12:00:40Z", vec![of_the_database("active", "2026-11-25T12:00:30Z")]);
    assert_eq!(opened[0].transition, AlertTransition::Triggered);

    let both =
        vec![of_the_server("active", "2026-11-25T12:01:30Z"), of_the_database("resolved", "2026-11-25T12:02:00Z")];
    let said = joined(&mut state, "2026-11-25T12:02:10Z", both);
    let [goes_on, taken] = &said[..] else { panic!("{said:?}") };
    assert_eq!((taken.transition, taken.resource_alias.as_str()), (AlertTransition::Triggered, "orders-server"));
    assert!(taken.summary.starts_with("This incident goes on with what was reported on shop."), "{taken:?}");
    assert_eq!((goes_on.transition, &goes_on.dedup_key), (AlertTransition::GoesOn, &opened[0].dedup_key));
    assert_eq!(goes_on.badge(), "GOES ON");
    let sentence =
        "The incident on shop isn't over. It goes on in the incident of orders-server, and Culprit follows it there.";
    assert_eq!(goes_on.summary, sentence);
    assert!(!said.iter().any(|event| event.transition == AlertTransition::Resolved));

    // Both messages can wait in the journal, and they say the same afterwards.
    let waiting = |event: &SanitizedAlertEvent| PendingRouteDelivery {
        route: "operations".into(),
        queued_at: "2026-11-25T12:02:10Z".into(),
        event: event.clone(),
        opening_ended: false,
    };
    state.pending_deliveries = said.iter().map(waiting).collect();
    store.save(&state).unwrap();
    let mut state = store.load().unwrap().state;
    let saved = state.pending_deliveries.iter().map(|delivery| delivery.event.clone()).collect::<Vec<_>>();
    assert_eq!(saved, said);

    let over = joined(&mut state, "2026-11-25T13:00:10Z", vec![of_the_server("resolved", "2026-11-25T13:00:00Z")]);
    let [over] = &over[..] else { panic!("the all-clear comes once: {over:?}") };
    assert_eq!((over.transition, &over.dedup_key), (AlertTransition::Resolved, &taken.dedup_key));
    assert_eq!(over.badge(), "RESOLVED");
}

#[test]
fn an_incident_that_already_goes_on_at_its_server_brings_no_alert_of_its_own() {
    let mut state = DeduplicationState::default();
    let both = vec![
        of_the_database("active", "2026-11-25T12:00:30Z"),
        of_the_database("resolved", "2026-11-25T12:02:00Z"),
        of_the_server("active", "2026-11-25T12:01:30Z"),
    ];
    let said = joined(&mut state, "2026-11-25T12:02:10Z", both);
    let [only] = &said[..] else { panic!("{said:?}") };
    assert_eq!((only.transition, only.resource_alias.as_str()), (AlertTransition::Triggered, "orders-server"));
    assert_eq!(only.course, None);
}

#[test]
fn an_incident_goes_on_before_the_connection_of_the_other_one_is_known() {
    let mut state = DeduplicationState::default();
    joined(&mut state, "2026-11-25T12:00:40Z", vec![of_the_database("active", "2026-11-25T12:00:30Z")]);
    let unnamed = IncidentAlertInput { goes_on_at: None, ..of_the_database("resolved", "2026-11-25T12:02:00Z") };
    let said = joined(&mut state, "2026-11-25T12:02:10Z", vec![unnamed]);
    assert_eq!(said[0].transition, AlertTransition::GoesOn);
    assert!(said[0].summary.starts_with("The incident on shop isn't over. It goes on in another incident"), "{said:?}");
}

/// All databases of a server can have an alert before the server has its own. It names a few of them, and counts many.
/// Its row can arrive later than theirs, and then the journal still knows them.
#[test]
fn an_incident_says_from_whose_alerts_it_takes_over_also_when_it_comes_later() {
    for (databases, said) in
        [(2, "on db-0 and db-1."), (5, "on db-0, db-1, db-2, db-3 and db-4."), (6, "on 6 connections.")]
    {
        let mut state = DeduplicationState::default();
        let of_all = |lifecycle: &str, until: &str| -> Vec<_> {
            let named = |index| IncidentAlertInput {
                connection_alias: format!("db-{index}"),
                episode_id: format!("of the database {index}"),
                ..of_the_database(lifecycle, until)
            };
            (0..databases).map(named).collect()
        };
        for (at, lifecycle) in [("12:00", "active"), ("12:02", "resolved"), ("12:03", "resolved")] {
            let rows = of_all(lifecycle, &format!("2026-11-25T{at}:30Z"));
            joined(&mut state, &format!("2026-11-25T{at}:40Z"), rows);
        }
        let late = joined(&mut state, "2026-11-25T12:04:10Z", vec![of_the_server("active", "2026-11-25T12:04:00Z")]);
        assert!(late[0].summary.contains(said), "{late:?}");
    }
}
