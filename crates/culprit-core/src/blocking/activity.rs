//! Bind a verified native read and its admitted engine to the common blocking graph.
use super::Blocking;
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation};
use culprit_checks::blocking::{Waits, from_activity};
use culprit_model::{ActivityKey, Engine, engine_access::EngineAccess, error::Result};
use culprit_protocol::{activity::SessionKind, blocking::WaitPlace};

pub fn analyze_activity_in(frame: &ActivityFrameEvidence<'_>, engine: Engine) -> Result<Option<Blocking>> {
    EngineAccess::admitted(engine).require_owner(frame.source().target.engine())?;
    from_activity(frame.index(), frame.context(), engine.spec())
}

/// Whom this request or session kept waiting in the read, and who made it wait.
pub fn place_in<'a>(
    frame: &ActivityFrameEvidence<'a>,
    key: &ActivityKey,
    engine: Engine,
) -> WaitPlace<'a, ActivityObservation> {
    Waits::for_anything(frame.index(), frame.sees_all(SessionKind::Waits)).place(key, engine.spec())
}

#[cfg(test)]
mod tests {
    use super::{ActivityFrameEvidence, analyze_activity_in, from_activity};
    use crate::telemetry::ActivityWait;
    use crate::telemetry::activity_frame::tests as frames;
    use culprit_model::ActivityScopeBasis;
    use culprit_model::engine_access::EngineAccess;
    use culprit_protocol::ActivityWaitOwner;

    #[test]
    fn scoped_activity_uses_admitted_wait_wording_for_a_qualified_instance() {
        let roster = culprit_portable_roster::builtin_roster();
        let reporting = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let declining = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let mut head = frames::request("42");
        let mut waiter = frames::request("43");
        head.scope = ActivityScopeBasis::InstanceMember;
        waiter.scope = ActivityScopeBasis::InstanceMember;
        waiter.wait = Some(ActivityWait {
            class: None,
            identified_resources: vec![],
            resources: None,
            native_type: Some("LCK_M_X".into()),
            elapsed_ms: Some(culprit_model::Counter::new(3000)),
            owners: vec![ActivityWaitOwner::Session {
                id: head.key.session.id.clone(),
                generation: Some(head.key.session.generation.clone()),
            }],
        });
        let rows = [head, waiter];
        let source = frames::instance_source(rows.len());
        let refs = frames::references(&source, &rows);
        let borrowed = frames::borrowed(&rows, &refs);
        let frame = ActivityFrameEvidence::new(&source, &borrowed, true).unwrap();
        assert!(frame.context().has_qualified_local_owner());

        let scoped = analyze_activity_in(&frame, reporting).unwrap().unwrap();
        assert_eq!(
            culprit_model::plan::digest(&serde_json::to_vec(&scoped).unwrap()),
            "151caa01836d3102afc562e45850d27e1cafd4057c4a93d4da83a891de5e4bb8"
        );
        assert_eq!(scoped.chains[0].wait_type.as_deref(), Some("LCK_M_X"));
        let other_words = from_activity(frame.index(), frame.context(), declining.spec()).unwrap().unwrap();
        assert!(other_words.chains[0].wait_type.is_none());
        assert_ne!(scoped.chains[0].headline, other_words.chains[0].headline);

        let expected = EngineAccess::admitted(declining).require_owner(reporting.id()).unwrap_err();
        let error = analyze_activity_in(&frame, declining).err().unwrap();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
        let empty = frames::instance_source(0);
        let empty = ActivityFrameEvidence::new(&empty, &[], true).unwrap();
        assert!(analyze_activity_in(&empty, reporting).unwrap().is_none());
        let error = analyze_activity_in(&empty, declining).err().unwrap();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
    }
}
