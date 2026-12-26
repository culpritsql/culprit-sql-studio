//! A follow-up read is whole only with every row that it promised.
use super::Participants;
use crate::{
    activity::MssqlActivityPoint,
    facts::MssqlFact,
    request_work::{
        compiler::focus::ActivityCompilationAdmissionFocusResult,
        memory::{ExecutionGrantState, focused::ActivityRequestMemoryFocusResult},
    },
    test_support::{page_waits, request_memory::observation},
};
use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity};
use culprit_mssql_portable::reports::focus::{
    CompilationAdmissionMembership, FocusSourceState, RequestMemoryMembership,
};
use culprit_protocol::{
    CollectionTarget,
    activity::{ActivityRequestFocus, ActivityWaitClass},
};

type Fact = MssqlFact<MssqlActivityPoint, (), ()>;

const FROM: &str = "2026-11-13T10:01:00Z";
const UNTIL: &str = "2026-11-13T10:01:01Z";

fn waits_for(class: ActivityWaitClass) -> ActivityRequestFocus<MssqlActivityPoint> {
    let mut focus = page_waits::writer().0.waiter.participant;
    focus.original.wait.as_mut().unwrap().class = Some(class);
    focus
}

fn database(engine: EngineId) -> CollectionTarget {
    DatabaseIdentity::server(engine, "shop", "fixture.invalid", 1433, None).into()
}

/// The answer about one grant and the others from the same place.
fn memory(subject: &NativeIdentity, peers: u32) -> Fact {
    Fact::FocusedRequestMemoryScope {
        result: Box::new(ActivityRequestMemoryFocusResult {
            focus: waits_for(ActivityWaitClass::ExecutionGrant),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            source: FocusSourceState::Matched,
            membership: RequestMemoryMembership::Observed,
            subject: Some(subject.clone()),
            resource: Some(NativeIdentity::new("pool 2")),
            peers,
            others: None,
        }),
    }
}

#[test]
fn every_grant_that_was_promised_comes_exactly_once() {
    let grants = ["61", "62", "63"].map(|id| observation::<MssqlActivityPoint>(id, ExecutionGrantState::Granted));
    let promise = memory(&grants[0].identity, 2);
    let came = |rows: &[usize]| {
        let mut seen = Participants::default();
        rows.iter().for_each(|row| seen.grants.record(&grants[*row]));
        move |promise: &Fact, records: Option<u32>| seen.keep_promise(promise, &database(crate::ID), records)
    };
    assert!(came(&[0, 1, 2])(&promise, Some(3)) && came(&[2, 0, 1])(&promise, Some(3)));
    for missing in [[1, 2], [0, 2], [0, 1]] {
        assert!(!came(&missing)(&promise, Some(3)) && !came(&missing)(&promise, Some(2)), "only {missing:?}");
    }
    assert!(!came(&[0, 1, 2, 1])(&promise, Some(3)), "one came twice");
    assert!(!came(&[0, 1, 2])(&promise, Some(4)), "the header counted another row");
    assert!(!came(&[0, 1, 2])(&promise, None), "a promise without a header");
    let another = memory(&NativeIdentity::new("64"), 2);
    assert!(!came(&[0, 1, 2])(&another, Some(3)), "the grant that the question was about is missing");
}

#[test]
fn the_waiting_request_and_every_gateway_come_exactly_once() {
    let promise = Fact::FocusedCompilationAdmissionScope {
        result: Box::new(ActivityCompilationAdmissionFocusResult {
            focus: waits_for(ActivityWaitClass::CompilationAdmission),
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            source: FocusSourceState::Matched,
            membership: CompilationAdmissionMembership::Observed,
            gateways: 2,
            waiters: None,
        }),
    };
    let came = |waiters: usize, gateways: &[&str]| {
        let mut seen = Participants::default();
        (0..waiters).for_each(|_| seen.compilation.record_waiter());
        gateways.iter().for_each(|id| seen.compilation.record_gateway(&NativeIdentity::new(*id)));
        seen.keep_promise(&promise, &database(crate::ID), Some(3))
    };
    assert!(came(1, &["small", "medium"]));
    assert!(!came(0, &["small", "medium"]) && !came(2, &["small", "medium"]));
    assert!(!came(1, &["small"]) && !came(1, &["small", "small"]) && !came(1, &["small", "medium", "big"]));
}

#[test]
fn a_read_about_nobody_promises_no_rows() {
    let kept = |engine| {
        let (nothing, scope) = (Participants::default(), Fact::ReadableSecondaryRecoveryScope);
        nothing.keep_promise(&scope, &database(engine), Some(0))
    };
    assert!(kept(crate::ID));
    assert!(!kept(EngineId::from_static("another-engine")), "SQL Server's scope in a read of another engine");
}
