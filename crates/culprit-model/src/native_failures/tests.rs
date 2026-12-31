use super::*;
use crate::NativeIdentity;

const ENGINE: EngineId = EngineId::from_static("fixture");

#[derive(EngineOwners)]
#[engine_owners(api = crate, id = crate::EngineId, fixed = ENGINE)]
struct Failure(u32);

impl NativeFailureEvent for Failure {
    const LOGGED_BY: SharedResourceKind = SharedResourceKind::Node;

    fn position(&self) -> u32 {
        self.0
    }
    fn valid_event(&self) -> bool {
        true
    }
    fn redact_event(&mut self) {}
}

#[test]
fn a_batch_belongs_to_a_server_of_the_engine_and_of_the_kind_that_writes_the_log() {
    let batch = |resource| NativeFailureBatch {
        source: "server-log".into(),
        observed_from: "2026-01-10T01:00:00Z".into(),
        observed_until: "2026-01-10T01:00:01Z".into(),
        resource,
        observations: vec![Failure(0)],
    };
    assert!(batch(None).is_valid(), "somebody supplied the log");
    let node = SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new("one"),
    };
    assert!(batch(Some(node.clone())).is_valid());
    for wrong in [
        SharedResourceIdentity { kind: SharedResourceKind::Instance, ..node.clone() },
        SharedResourceIdentity { engine: EngineId::from_static("another"), ..node.clone() },
        SharedResourceIdentity { native: NativeIdentity::new(""), ..node },
    ] {
        assert!(!batch(Some(wrong.clone())).is_valid(), "{wrong:?}");
    }
}
