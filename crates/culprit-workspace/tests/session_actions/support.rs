use culprit_core::LiveState;
use culprit_model::{
    ActivityKey, EngineId, NativeActivityIdentity, SessionAction,
    identity::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_protocol::{CollectionTarget, NativeReadContext, Session, SessionActionTarget, SourcePartition};
use culprit_protocol::{SessionActionRequest, SessionActionRoute};

/// Structurally valid synthetic native facts; this fixture supplies no production identity or cost authority.
pub(crate) fn target(engine: EngineId, session: &str) -> SessionActionTarget {
    let mut database = DatabaseIdentity::server(engine.clone(), "shop", "action.fixture.invalid", 5432, None);
    database.incarnation = Some("native-database-generation".into());
    SessionActionTarget {
        context: NativeReadContext {
            target: CollectionTarget::Database(database),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("synthetic-native-namespace"),
                    native: NativeIdentity::new("synthetic-native-member"),
                }),
                epoch: Some("synthetic-native-process-generation".into()),
            },
            observed_from: "2026-11-15T10:00:00Z".into(),
            observed_until: "2026-11-15T10:00:01Z".into(),
            database_writable: Some(true),
        },
        activity: ActivityKey {
            session: NativeActivityIdentity { id: session.into(), generation: "2026-10-23T21:00:00.123456Z".into() },
            request: Some(NativeActivityIdentity {
                id: "native-request".into(),
                generation: "native-request-generation".into(),
            }),
            transaction: None,
        },
        statement: Some(NativeIdentity::new("native-original-statement")),
    }
}

pub(crate) fn live(engine: EngineId, id: &str) -> LiveState {
    let target = target(engine.clone(), id);
    let session = &target.activity.session;
    let displayed =
        crate::fixture_admission::fixture_engine(engine).spec().live_session_id(&session.id, &session.generation);
    let row: Session = serde_json::from_value(serde_json::json!({
        "id": displayed,
        "state": "active",
        "sql": "SELECT original_native_request",
        "action_target": target,
    }))
    .unwrap();
    LiveState {
        idle_in_transaction: Vec::new(),
        activity_census: None,
        session_census: None,
        notes: vec![],
        taken_at: "2026-11-15T10:00:01Z".into(),
        sessions: vec![row],
        waits: vec![],
        session_actions: vec![SessionAction::Cancel, SessionAction::Terminate],
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    }
}

/// Used only to prove refusal ordering; an arbitrary revision never supplies permission to perform an action.
pub(crate) fn unbound_request(connection: &str, action: SessionAction) -> SessionActionRequest {
    SessionActionRequest {
        route: SessionActionRoute { connection: connection.into(), revision: "0".repeat(64) },
        target: target(culprit_portable_roster::engine_ids::POSTGRES, "42"),
        action,
    }
}
