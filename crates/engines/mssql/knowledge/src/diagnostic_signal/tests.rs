//! Which waits of a request start an investigation, and what the request has to carry for it.
use super::MssqlDiagnosticSignal as Signal;
use crate::{activity::MssqlActivityPoint, source_read::MssqlQuestion, test_support::page_waits};
use culprit_model::{
    ActivityScopeBasis::{self, InstanceMember, OtherDatabase, RequestDatabase},
    NativeIdentity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{ActivityWaitClass as Class, NativeRecordIdentity, TelemetryStream};

/// A request of the database, or of the whole instance, in a wait of this class.
fn waiting(class: Option<Class>, scope: ActivityScopeBasis) -> MssqlActivityPoint {
    let mut request = page_waits::observation().request;
    request.scope = scope;
    let wait = request.wait.as_mut().unwrap();
    (wait.class, wait.identified_resources) = (class, vec![]);
    request
}

fn resource(kind: WaitResourceKind, id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind, native: NativeIdentity::new(id) }
}

/// The one question a signal has, or the reason its history has none.
fn question(signal: &Signal) -> String {
    signal.history_question().map_or_else(str::to_owned, |_| "workers".into())
}

/// Only the coordinator's own wait says that worker tasks do the work. Any other wait, or none, says nothing about them.
#[test]
fn a_request_shows_that_it_waits_for_its_workers_only_by_its_own_wait() {
    use crate::request_work::participant::waits_for_its_workers;
    let mut request = waiting(None, RequestDatabase);
    for (native, workers) in [
        ("CXPACKET", true),
        ("CXCONSUMER", true),
        ("CXSYNC_PORT", true),
        ("PAGELATCH_EX", false),
        ("LCK_M_X", false),
        ("SOS_SCHEDULER_YIELD", false),
    ] {
        request.wait.as_mut().unwrap().native_type = Some(native.into());
        assert_eq!(waits_for_its_workers(&request), workers, "{native}");
    }
    request.wait.as_mut().unwrap().native_type = None;
    assert!(!waits_for_its_workers(&request), "a wait without a name");
    request.wait = None;
    assert!(!waits_for_its_workers(&request), "a request that runs");
}

/// Memory and compilation are resources of the instance. Workers and the log limit are followed for one database.
#[test]
fn each_wait_is_followed_where_its_resource_is_known() {
    let asked = |class, scope| Signal::request(&waiting(class, scope)).as_ref().map(question);
    for (class, name, anywhere) in [
        (Class::ExecutionGrant, "memory", true),
        (Class::CompilationAdmission, "compilation", true),
        (Class::WorkerQueue, "workers", false),
        (Class::LogRateGovernance, "log", false),
    ] {
        assert_eq!(asked(Some(class), RequestDatabase).as_deref(), Some(name));
        assert_eq!(asked(Some(class), InstanceMember).as_deref(), anywhere.then_some(name));
        assert_eq!(asked(Some(class), OtherDatabase), None, "{name} of another database");
    }
    assert_eq!(asked(Some(Class::SubtransactionMetadata), RequestDatabase), None, "PostgreSQL's");
    assert_eq!(asked(None, RequestDatabase), None);
    let mut session = waiting(Some(Class::ExecutionGrant), RequestDatabase);
    session.key.request = None;
    assert!(Signal::request(&session).is_none(), "a session without a request waits for nothing");
}

#[test]
fn only_a_worker_wait_is_asked_about_without_an_enrolled_request() {
    for class in [Class::ExecutionGrant, Class::CompilationAdmission, Class::WorkerQueue, Class::LogRateGovernance] {
        let signal = Signal::request(&waiting(Some(class), RequestDatabase)).unwrap();
        let expected = (class == Class::WorkerQueue).then_some(MssqlQuestion::WorkerStarvation);
        assert_eq!(signal.unenrolled_wait_question(), expected, "{class:?}");
        assert!(!signal.accepts_participant_recovery(), "{class:?}");
    }
}

#[test]
fn every_page_a_request_waits_for_is_followed() {
    let mut request = waiting(None, RequestDatabase);
    request.wait.as_mut().unwrap().identified_resources = vec![
        resource(WaitResourceKind::MemoryPage, "5:1:42"),
        resource(WaitResourceKind::DataLock, "5:1:43"),
        resource(WaitResourceKind::PageIo, "5:1:44"),
        resource(WaitResourceKind::MemoryPage, ""),
    ];
    let followed = Signal::pages(&request).collect::<Vec<_>>();
    let named = followed.iter().map(|signal| match signal {
        Signal::PageWait { resource, .. } => resource.native.id.as_str(),
        _ => unreachable!(),
    });
    assert_eq!(named.collect::<Vec<_>>(), ["5:1:42", "5:1:44"]);
    for signal in &followed {
        assert!(signal.is_valid() && signal.accepts_participant_recovery());
        assert_eq!((signal.activity_key(), question(signal).as_str()), (&request.key, "page"));
        assert_eq!(signal.unenrolled_wait_question(), None);
    }
}

#[test]
fn a_signal_names_its_request_and_its_statement() {
    let signals = |change: fn(&mut MssqlActivityPoint)| {
        let mut request = waiting(Some(Class::ExecutionGrant), RequestDatabase);
        request.wait.as_mut().unwrap().identified_resources = vec![resource(WaitResourceKind::MemoryPage, "5:1:42")];
        let mut signals = Signal::pages(&request).chain(Signal::request(&request)).collect::<Vec<_>>();
        change(&mut request);
        for signal in &mut signals {
            let (Signal::PageWait { key, statement_identity, .. } | Signal::RequestMemory { key, statement_identity }) =
                signal
            else {
                unreachable!()
            };
            (*key, *statement_identity) = (request.key.clone(), request.statement_identity.clone());
        }
        signals.iter().map(Signal::is_valid).collect::<Vec<_>>()
    };
    assert_eq!(signals(|_| {}), [true, true]);
    assert_eq!(signals(|request| request.statement_identity = None), [true, true], "it was not read");
    assert_eq!(signals(|request| request.statement_identity = Some(NativeIdentity::new(""))), [false, false]);
    assert_eq!(signals(|request| request.key.request = None), [false, false]);
    assert_eq!(signals(|request| request.key.session.id.clear()), [false, false]);
    let lock = Signal::PageWait {
        key: page_waits::request("42").key,
        statement_identity: None,
        resource: resource(WaitResourceKind::DataLock, "5:1:42"),
    };
    assert!(!lock.is_valid(), "a lock is no page");
}

/// A task address is used again, so the page that was read with the task tells which wait it was.
#[test]
fn a_waiting_task_is_known_by_the_page_that_was_read_with_it() {
    let (focus, ..) = page_waits::holder();
    let signal = Signal::PageTaskWait {
        key: focus.participant.original.key.clone(),
        statement_identity: focus.participant.statement_identity.clone().unwrap(),
        parent: Box::new(focus.participant.parent.clone()),
        page: Box::new(focus.page.clone()),
        task: Box::new(focus.task.clone()),
        database_writable: true,
    };
    assert!(signal.is_valid() && !signal.accepts_participant_recovery());
    assert_eq!(question(&signal), "task-page");
    type Change = fn(&mut Signal);
    let changed: [(&str, Change); 8] = [
        ("statement", |signal| {
            let Signal::PageTaskWait { statement_identity, .. } = signal else { unreachable!() };
            statement_identity.id.clear();
        }),
        ("request of the roster", |signal| {
            let Signal::PageTaskWait { parent, .. } = signal else { unreachable!() };
            let NativeRecordIdentity::Activity(key) = &mut parent.native_key else { unreachable!() };
            key.session.id = "43".into();
        }),
        ("kind of the roster", |signal| {
            let Signal::PageTaskWait { parent, page, .. } = signal else { unreachable!() };
            parent.native_key = page.native_key.clone();
        }),
        ("stream of the page", |signal| {
            let Signal::PageTaskWait { page, .. } = signal else { unreachable!() };
            page.stream = TelemetryStream::ActivityObservations;
        }),
        ("read of the page", |signal| {
            let Signal::PageTaskWait { parent, page, .. } = signal else { unreachable!() };
            page.capture = parent.capture.clone();
        }),
        ("address of the task", |signal| {
            let Signal::PageTaskWait { task, .. } = signal else { unreachable!() };
            task.task_address = "0000000000000099".into();
        }),
        ("session of the task", |signal| {
            let Signal::PageTaskWait { task, .. } = signal else { unreachable!() };
            task.session_id = 43;
        }),
        ("kind of the page", |signal| {
            let Signal::PageTaskWait { task, .. } = signal else { unreachable!() };
            task.resource.kind = WaitResourceKind::PageIo;
        }),
    ];
    for (what, change) in changed {
        let mut other = signal.clone();
        change(&mut other);
        assert!(!other.is_valid(), "another {what}");
    }
}
