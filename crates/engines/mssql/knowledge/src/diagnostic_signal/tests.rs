//! Which waits of a request start an investigation, and what the request has to carry for it.
use super::{MssqlDiagnosticSignal as Signal, WaitingRequest, original::MssqlOriginalCondition};
use crate::{
    activity::MssqlActivityPoint,
    facts::MssqlFact,
    request_work::task_space::HeldTemporarySpace,
    test_support::{
        page_waits,
        request_memory::context,
        saved::{Fact, Row, Source},
    },
};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit, Trouble, WaitLimit},
    own_conditions::{KnownCondition as _, OwnConditions},
    own_incidents::{IncidentRead, OwnIncidents as _, Recorded},
    own_signals::{DeclaredSignal as _, GeneralQuestion, OwnSignal, SeesSignals, SignalName},
    test_support::{saved_conditions, saved_signals},
};
use culprit_model::{
    ActivityScopeBasis::{self, InstanceMember, OtherDatabase, RequestDatabase},
    MeasurementScope, NativeIdentity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    ActivityPopulation, ActivityWaitClass as Class, NativeRecordIdentity, TelemetryStream,
    blocking::Contended,
    diagnostic_scope::{DiagnosticPopulation, DiagnosticScope},
    own_rows::RowView,
};
use serde::Deserialize as _;
use serde_json::Value;
use std::borrow::Cow;

mod unanswered;

/// Each part of a saved trouble loses its name in turn. Then it no longer says what it is about.
#[test]
fn a_saved_trouble_keeps_all_of_its_parts() {
    /// The text itself, or the first identity in it.
    fn unnamed(part: &mut Value) {
        match part {
            Value::Object(fields) => unnamed(fields.values_mut().next().expect("an identity")),
            name => *name = "".into(),
        }
    }
    let is_valid = |saved: &Value| MssqlOriginalCondition::deserialize(saved).unwrap().is_valid();
    let mut parts = 0;
    for line in include_str!("original/saved.jsonl").lines() {
        let saved = serde_json::from_str::<Value>(line).unwrap()["saved"].take();
        assert!(is_valid(&saved), "{saved}");
        for name in saved.as_object().unwrap().keys().filter(|name| *name != "kind") {
            let mut broken = saved.clone();
            unnamed(&mut broken[name]);
            assert!(!is_valid(&broken), "{broken}");
            parts += 1;
        }
        if saved["kind"] == "mssql-temporary-space" {
            let mut idle = saved.clone();
            idle["request"]["request"] = Value::Null;
            assert!(!is_valid(&idle), "a session without a request holds it");
        }
    }
    assert_eq!(parts, 7);
}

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
    match signal.name() {
        SignalName::Own(_) => "workers".into(),
        SignalName::Kind(kind) => kind.into(),
    }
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
fn each_shortage_asks_about_the_others_too() {
    for class in [Class::ExecutionGrant, Class::CompilationAdmission, Class::WorkerQueue, Class::LogRateGovernance] {
        let signal = Signal::request(&waiting(Some(class), RequestDatabase)).unwrap();
        // Memory and compilation have a report of their own. The case follows it, and not each of its other reads.
        let general = match class {
            Class::ExecutionGrant | Class::CompilationAdmission => GeneralQuestion::AboutTheRequestAndOthers,
            // No poll shows a text. The question about the log's components names nobody, and the one about the workers
            // reads only the texts of those who are still there.
            _ => GeneralQuestion::AboutThoseInvolved,
        };
        assert_eq!(signal.general_question(), general, "{class:?}");
        assert_eq!(signal.contended(), Some(Contended::Shortage(class)), "what all who wait like this have in common");
    }
}

/// Each of them only counts if it lasts, or together with others in the same trouble.
#[test]
fn a_short_wait_for_memory_compiling_a_worker_or_the_log_is_no_incident_by_itself() {
    let classes = [Class::ExecutionGrant, Class::CompilationAdmission, Class::WorkerQueue, Class::LogRateGovernance];
    let mut troubles = std::collections::BTreeSet::new();
    for class in classes {
        let signal = |id: &str| {
            let mut request = waiting(Some(class), RequestDatabase);
            request.key = page_waits::request(id).key;
            Signal::request(&request).unwrap()
        };
        let (one, other) = (signal("42"), signal("43"));
        assert_eq!(one.declared().limit, IncidentLimit::Wait(WaitLimit::WAIT), "{class:?}");
        assert_eq!(one.shared_trouble(), other.shared_trouble(), "{class:?}");
        troubles.insert(one.shared_trouble().expect("they wait for the same thing").into_owned());
    }
    assert_eq!(troubles.len(), classes.len(), "{troubles:?}");
}

/// The request that opened the incident can have ended long before somebody asks.
#[test]
fn anybody_who_waits_for_the_same_can_be_asked_about_a_shortage() {
    use crate::request_work::participant::MssqlRequestFocus as _;
    let opened = |class| {
        let mut request = waiting(Some(class), RequestDatabase);
        request.key = page_waits::request("43").key;
        Signal::request(&request).unwrap()
    };
    let mut other = page_waits::identified_request();
    let mut accepted = |opened: &Signal, class: Option<Class>, native: &str| {
        let wait = other.original.wait.as_mut().unwrap();
        (wait.class, wait.native_type, wait.identified_resources) = (class, Some(native.into()), vec![]);
        assert_ne!(opened.activity_key(), &other.original.key);
        [opened.matches_request_memory(&other), opened.matches_compilation_admission(&other)]
    };
    let (memory, compiling) = (Class::ExecutionGrant, Class::CompilationAdmission);
    let (for_memory, for_compiling) = ("RESOURCE_SEMAPHORE", "RESOURCE_SEMAPHORE_QUERY_COMPILE");
    assert_eq!(accepted(&opened(memory), Some(memory), for_memory), [true, false]);
    assert_eq!(accepted(&opened(compiling), Some(compiling), for_compiling), [false, true]);
    assert_eq!(accepted(&opened(memory), Some(compiling), for_compiling), [false, false]);
    assert_eq!(accepted(&opened(compiling), Some(memory), for_memory), [false, false]);
    // The question about a grant also serves a request whose client doesn't fetch its rows. That one lacks no memory.
    assert_eq!(accepted(&opened(memory), None, "ASYNC_NETWORK_IO"), [false, false]);
    assert!(other.is_request_memory_focus());
}

/// Session numbers begin again when the server starts. So a task of the run before says nothing about the one now.
#[test]
fn who_holds_the_page_of_a_task_is_asked_only_in_the_run_that_showed_it() {
    let (focus, ..) = page_waits::holder();
    let signal = Signal::from_task(&focus).unwrap();
    let asked = &focus.participant;
    let scope = DiagnosticScope::<Source> {
        target: asked.target.clone(),
        partition: asked.partition.clone(),
        source: asked.source.clone(),
        population: DiagnosticPopulation::Activity {
            population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
        },
        measurement_scope: MeasurementScope::Database,
        native_epoch: asked.epoch.clone(),
        only_writer: false,
        hidden_start: None,
    };
    assert!(signal.matches_task(&scope, &focus));
    for run in [Some("another-run".to_owned()), None] {
        let restarted = DiagnosticScope { native_epoch: run, ..scope.clone() };
        assert!(!signal.matches_task(&restarted, &focus), "{:?}", restarted.native_epoch);
    }
    let of_another_source = DiagnosticScope { source: "another".into(), ..scope };
    assert!(!signal.matches_task(&of_another_source, &focus));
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
        assert!(signal.is_valid() && matches!(signal.contended(), Some(Contended::Resource(_))));
        assert_eq!((signal.activity_key(), question(signal).as_str()), (&request.key, "page"));
        assert_eq!(signal.general_question(), GeneralQuestion::AboutTheRequestAndOthers);
    }
}

#[test]
fn requests_that_wait_for_one_page_say_whether_it_is_in_memory_or_comes_from_storage() {
    let waits_for = |kind| {
        let mut request = waiting(None, RequestDatabase);
        request.wait.as_mut().unwrap().identified_resources = vec![resource(kind, "5:1:42")];
        Signal::pages(&request).next().unwrap().shared_trouble().map(Cow::into_owned)
    };
    assert_eq!(waits_for(WaitResourceKind::PageIo).as_deref(), Some("storage page 5:1:42"));
    assert_eq!(waits_for(WaitResourceKind::MemoryPage).as_deref(), Some("memory page 5:1:42"));
}

#[test]
fn a_signal_names_its_request_and_its_statement() {
    let signals = |change: fn(&mut MssqlActivityPoint)| {
        let mut request = waiting(Some(Class::ExecutionGrant), RequestDatabase);
        request.wait.as_mut().unwrap().identified_resources = vec![resource(WaitResourceKind::MemoryPage, "5:1:42")];
        let mut signals = Signal::pages(&request).chain(Signal::request(&request)).collect::<Vec<_>>();
        change(&mut request);
        for signal in &mut signals {
            let (Signal::PageWait { key, statement_identity, .. }
            | Signal::RequestMemory(WaitingRequest { key, statement_identity, .. })) = signal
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
        code: None,
        resource: resource(WaitResourceKind::DataLock, "5:1:42"),
    };
    assert!(!lock.is_valid(), "a lock is no page");
}

/// What a page belonged to after the wait doesn't tell who wrote to it before. So the next wait for it is asked about.
#[test]
fn only_a_page_that_was_found_in_time_leads_to_its_writers() {
    use crate::{diagnostic_report::MssqlDiagnosticReport, focused_recipe::MssqlFocusedRecipeKind as Recipe};
    use culprit_protocol::{diagnostic_revision::NativeAnswer as _, own_focus::OwnAnswer as _};
    let page = page_waits::observation();
    let mut request = page.request.clone();
    request.wait.as_mut().unwrap().identified_resources = vec![page.resource.clone()];
    let signal = Signal::pages(&request).next().unwrap();
    let key = NativeRecordIdentity::Operational { source: page.source.clone(), key: page.key().unwrap() };
    let observation = page_waits::reference(key, 0);
    let [in_time, late] = [false, true].map(|after_wait| MssqlDiagnosticReport::PageWait {
        observation: observation.clone(),
        blocking_contexts: vec![],
        after_wait,
    });
    assert_eq!(signal.primary_questions(None), [Recipe::PageWait]);
    assert_eq!(signal.primary_questions(Some(&in_time)), [Recipe::PageWaitWriters, Recipe::PageWait]);
    assert_eq!(signal.primary_questions(Some(&late)), [Recipe::PageWait]);
    assert_eq!((in_time.leads_on_from(), late.leads_on_from()), (Some(&observation), None));
    assert!(in_time.came_in_time() && !late.came_in_time());
}

/// The collector plans its first questions here and asks only what is declared. A read that the declaration forgot would
/// never be asked.
#[test]
fn a_signal_declares_the_reads_of_its_first_questions() {
    use crate::{
        capture_recipes::{DECLARED, Selects},
        diagnostic_report::MssqlDiagnosticReport,
    };
    let mut page = waiting(None, RequestDatabase);
    page.wait.as_mut().unwrap().identified_resources = vec![resource(WaitResourceKind::MemoryPage, "5:1:42")];
    let (focus, ..) = page_waits::holder();
    let known = MssqlDiagnosticReport::PageWait {
        observation: focus.participant.parent.clone(),
        blocking_contexts: vec![],
        after_wait: false,
    };
    let requests = [Class::ExecutionGrant, Class::CompilationAdmission]
        .map(|class| Signal::request(&waiting(Some(class), RequestDatabase)).unwrap());
    let mut asked = Vec::new();
    for (signal, report) in requests
        .into_iter()
        .map(|signal| (signal, None))
        .chain(Signal::pages(&page).flat_map(|signal| [(signal.clone(), None), (signal, Some(&known))]))
    {
        for question in signal.primary_questions(report) {
            let reads =
                DECLARED.iter().filter(|read| matches!(read.selects, Selects::Focused(kind) if kind == question));
            for read in reads {
                assert!(signal.kind().1.asks.includes(read.id), "{}", read.id);
                asked.push(read.id);
            }
        }
    }
    asked.sort_unstable();
    asked.dedup();
    let expected = [
        "mssql.focused-compiler-admission",
        "mssql.focused-page-wait",
        "mssql.focused-page-wait-writers",
        "mssql.focused-request-memory",
        "mssql.focused-shared-compiler-admission",
        "mssql.focused-shared-tempdb-page-wait",
    ];
    assert_eq!(asked, expected);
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
    assert!(signal.is_valid() && signal.contended().is_none());
    assert_eq!(question(&signal), "task-page");
    assert_eq!(signal.general_question(), GeneralQuestion::AboutItsEvidence, "the poll's row doesn't have the task");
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

/// The poll can find a request before SQL Server names its first statement, and the next one while that statement runs.
#[test]
fn a_request_shares_the_same_trouble_before_and_after_it_reaches_a_statement() {
    let page = |id: &str| vec![resource(WaitResourceKind::MemoryPage, id)];
    let request = |class, on: &str, statement: Option<&str>| {
        let mut request = waiting(Some(class), RequestDatabase);
        request.wait.as_mut().unwrap().identified_resources = page(on);
        request.statement_identity = statement.map(NativeIdentity::new);
        let code = crate::request_work::mssql_request_code("AB12", 7).unwrap();
        request.code = request.statement_identity.is_none().then_some(code);
        MssqlFact::<(), (), ()>::seen_in(&request)
    };
    let shared = |signals: &[Signal]| signals.iter().map(Trouble::contended).collect::<Vec<_>>();
    let classes = [Class::ExecutionGrant, Class::CompilationAdmission, Class::WorkerQueue, Class::LogRateGovernance];
    for (class, next) in classes.into_iter().zip(classes.into_iter().cycle().skip(1)) {
        let (before, now) = (request(class, "5:1:42", None), request(class, "5:1:42", Some("AB12")));
        assert_ne!(before, now);
        assert_eq!(shared(&before), shared(&now), "{class:?}");
        let other = shared(&request(next, "5:1:43", None));
        assert!(shared(&before).iter().all(|one| one.is_some() && !other.contains(one)), "{class:?}, another trouble");
    }
}

#[test]
fn a_signal_has_a_statement_or_its_code() {
    use crate::request_work::{mssql_request_code_identity, mssql_request_statement_identity};
    let code = mssql_request_code_identity("AB12", 7);
    let signal = |statement_identity, code| {
        Signal::RequestMemory(WaitingRequest { key: page_waits::request("42").key, statement_identity, code })
    };
    let statement = || mssql_request_statement_identity("AB12", 0, -1, 7);
    assert!(signal(None, code.clone()).is_valid() && signal(statement(), None).is_valid());
    assert!(!signal(statement(), code).is_valid());
    let nameless = culprit_protocol::activity::CodeIdentity::new(NativeIdentity::new(""));
    assert!(!signal(None, Some(nameless)).is_valid());
}

/// Reports and open cases have them like this. What a signal declares as its first question is the one that it really
/// asks, and the state of the case follows that question.
#[test]
fn every_signal_keeps_its_saved_form_and_follows_its_own_first_question() {
    use crate::focused_recipe::rules;
    use culprit_protocol::collector_diagnostics::WholePoll;
    for signal in saved_signals::<Signal>(Signal::CASES, include_str!("saved.jsonl")) {
        let own = signal.primary_questions(None).first().map(|first| rules(*first).recipe.whole_poll);
        let fits = match signal.general_question() {
            GeneralQuestion::AboutTheRequestAndOthers => own == Some(Some(WholePoll::Latest)),
            // All engines share these two questions.
            GeneralQuestion::AboutTheRequest | GeneralQuestion::AboutThoseInvolved => own.is_none(),
            // It needs a row of a later read.
            GeneralQuestion::AboutItsEvidence => matches!(signal, Signal::PageTaskWait { .. }),
            GeneralQuestion::Nothing => false,
        };
        assert!(fits, "{signal:?} declares {:?} and asks {own:?}", signal.general_question());
    }
}

#[test]
fn every_trouble_in_a_row_keeps_its_saved_form_and_opens_from_its_limit_on() {
    // One row alone doesn't show these.
    let others = [
        ("WorkerQueue", Extent::times(4)),
        ("WorkerQueue", Extent::times(5)),
        ("ExtendedEvent", Extent::times(1)),
        ("TemporarySpace", HeldTemporarySpace::extent(Some((1 << 30) - 1))),
        ("TemporarySpace", HeldTemporarySpace::extent(Some(1 << 30))),
    ];
    let shown_by = |dataset: Option<_>, fact: &Fact| {
        let dataset = dataset?;
        let source = Source::snapshot(context(), dataset, "the server's own rows", 1, true);
        let read = IncidentRead { source: &source, dataset, recorded: Recorded::Nothing };
        let row = source.row("row", fact.clone());
        let row = RowView { own: Some(fact), row: &row };
        let condition = Fact::condition(<Fact as OwnConditions<_, Row>>::family(&read)?, &read, &row)?;
        let names = Fact::names(&condition, &row);
        Some((condition, Fact::extent(&read, &row).unwrap_or_else(|| fact.incident_extent()), names))
    };
    saved_conditions(MssqlOriginalCondition::CASES, include_str!("original/saved.jsonl"), shown_by, &others);
}

#[test]
fn a_row_ends_only_a_trouble_that_it_can_show() {
    use crate::{
        dataset::IncidentFamily::{Cleanup, MemoryFailures},
        memory_failures::OutOfMemory,
        recorded_troubles::{all_over, is_over_by},
        test_support::memory_failures::observation,
    };
    let failure: Fact = MssqlFact::MssqlOutOfMemory(Box::new(observation()));
    assert_eq!(is_over_by::<OutOfMemory, _, _, _>(MemoryFailures, &failure), Some(false));
    assert_eq!(is_over_by::<OutOfMemory, _, _, _>(Cleanup, &failure), None);

    let (over, goes_on) = (Some(true), Some(false));
    for (kinds, is_over) in [
        ([None, None], false),
        ([over, None], true),
        ([None, goes_on], false),
        ([over, goes_on], false),
        ([over, over], true),
    ] {
        assert_eq!(all_over(kinds), is_over, "{kinds:?}");
    }
}

#[test]
fn a_task_ends_its_trouble_once_it_holds_no_space() {
    use crate::{dataset::MssqlDataset, test_support::task_space::keeping};
    let source = Source::new(context(), MssqlDataset::TaskSpace, "the server's own rows", 1);
    let read = IncidentRead { source: &source, dataset: source.snapshot.dataset, recorded: Recorded::Nothing };
    let mut unknown = keeping(0, 0);
    unknown.user_allocated_pages = None;
    for (task, is_over, holds) in [
        (keeping(1, 0), false, "a temporary table"),
        (keeping(0, 1), false, "a sort"),
        (unknown, false, "nobody knows what"),
        (keeping(0, 0), true, "nothing"),
    ] {
        let fact: Fact = MssqlFact::TaskSpace(Box::new(task));
        let row = source.row("row", fact.clone());
        let row = RowView { own: Some(&fact), row: &row };
        let family = <Fact as OwnConditions<_, Row>>::family(&read).unwrap();
        assert_eq!(<Fact as OwnConditions<_, _>>::is_over(family, &read, &row), is_over, "it holds {holds}");
    }
}
