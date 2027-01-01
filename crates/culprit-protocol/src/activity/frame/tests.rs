use super::*;
use crate::{SourcePartition, activity::ActivityPoint};
use culprit_model::{
    DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::{HiddenStart, UnplacedAnswer},
};
use std::convert::Infallible;

const ENGINE: EngineId = EngineId::from_static("fixture");

/// Whether a whole poll of this server that shows nobody proves that a session which was there before is gone.
fn proves_that_it_is_gone(member: Option<&str>, epoch: Option<&str>, hides_its_start: bool) -> bool {
    let named = |name: &str| SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new(name),
    };
    let epoch = epoch.map(str::to_owned);
    let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
    let mut native = super::super::tests::description(0, true);
    native.epoch.clone_from(&epoch);
    native.coverage.hidden_start = hides_its_start.then(|| Box::new(HiddenStart { answer, ran_since: None }));
    let context = NativeReadContext {
        target: DatabaseIdentity::server(ENGINE, "orders", "db.example.test", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: member.map(named), epoch },
        observed_from: native.observed_from.clone(),
        observed_until: native.observed_until.clone(),
        database_writable: None,
    };
    let nobody =
        std::iter::empty::<&ActivityPoint<Option<Box<super::super::ActivitySessionContext<Infallible>>>, Infallible>>();
    let frame = ActivityFrameEvidence {
        source: &(),
        native: &native,
        context,
        scope_id: "a".repeat(64),
        index: ActivityIndex::with_authority(nobody, |_| true).unwrap(),
        references: BTreeMap::new(),
        read_complete: true,
    };
    let session = NativeActivityIdentity { id: "51".into(), generation: "2020-01-01T05:00:00Z".into() };
    frame.proves_absence(&ActivityKey { session, request: None, transaction: None })
}

/// Otherwise an incident ends because somebody polled another server or another run of it, while its trouble goes on.
#[test]
fn only_a_poll_of_a_known_server_that_names_or_hides_its_start_proves_that_a_session_is_gone() {
    assert!(proves_that_it_is_gone(Some("one"), Some("started"), false));
    assert!(proves_that_it_is_gone(Some("one"), None, true));
    assert!(!proves_that_it_is_gone(Some("one"), None, false), "nobody knows which run that was");
    assert!(!proves_that_it_is_gone(None, None, true), "nobody knows which server that was");
    assert!(!proves_that_it_is_gone(None, Some("started"), false));
}
