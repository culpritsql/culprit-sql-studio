//! One changed thing in the earlier captures is enough to refuse what was made from them.
use super::*;
use crate::{
    activity::MssqlActivityPoint,
    request_work::page_waits::{
        NativePageWait, PageWaitRelation, PageWaitRequestState,
        focus::{ActivityWaitFocusResult, plan::coordinator},
    },
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::{holder, writer},
    },
};
use culprit_model::{ActivityScopeBasis, MeasurementScope, NativeIdentity, plan::digest};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use culprit_protocol::{
    DiagnosticEvidenceRef, activity::ActivityWaitFocus, collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::FocusPlan,
};

type Fact = MssqlFact<MssqlActivityPoint, ActivitySource, ()>;
type Question = MssqlDiagnosticFocus<MssqlActivityPoint>;

const SEEN_AT: &str = "2026-11-13T09:59:59Z";

/// Session 42 waits for a page, and session 43 runs beside it.
#[derive(Clone)]
struct Poll {
    source: ActivitySource,
    rows: Vec<MssqlActivityPoint>,
    receipts: Vec<DiagnosticEvidenceRef>,
    complete: bool,
}

impl Poll {
    fn new() -> Self {
        let (focus, context, observation) = writer();
        let other = observation.candidates.into_iter().next().unwrap().request.unwrap();
        let rows = vec![focus.waiter.participant.original, other];
        let source = ActivitySource::read(&context, SEEN_AT, rows.len());
        let receipts = receipts(&source, &rows);
        Self { source, rows, receipts, complete: true }
    }

    fn capture(&self) -> DiagnosticCaptureRef {
        self.receipts[0].capture_ref()
    }

    /// Whether every capture fits that the engine asks for. That they also belong together is the host's to say.
    fn proves(&self, built: &impl Provable<ActivitySource, MssqlActivityPoint, Fact>, read: Option<&PageRead>) -> bool {
        let poll = frame(&self.source, &self.rows, &self.receipts, self.complete);
        let from_read = built.built_from().is_some_and(|from| from.selection.later_row().is_some());
        assert!(from_read || read.is_none_or(|read| !built.is_shown_by_row(&read.row())), "it goes back to no read");
        from_read == read.is_some()
            && read.is_none_or(|read| built.is_shown_by_row(&read.row()))
            && built.is_shown_by_poll(&poll).unwrap()
    }

    /// What a question about every request of the poll names, with the request of session 42 as the one that asks.
    fn tasks(&self) -> (ActivityRequestFocus<MssqlActivityPoint>, NativeReadContext, AskedRequests) {
        let poll = frame(&self.source, &self.rows, &self.receipts, true);
        let focus =
            ActivityRequestFocus::from_original(&self.source, &self.rows[0], &self.receipts[0]).unwrap().unwrap();
        let named = Question::page_wait_task_requests(&poll).unwrap().asked_about(&focus.original.key);
        (focus, poll.context().clone(), named)
    }
}

/// The page that a later read found, with what that read was for.
#[derive(Clone)]
struct PageRead {
    source: ActivitySource,
    scope: Fact,
    reference: DiagnosticEvidenceRef,
    fact: Fact,
}

impl PageRead {
    fn row(&self) -> LaterRow<'_, ActivitySource, Fact> {
        LaterRow { source: &self.source, scope: &self.scope, reference: &self.reference, fact: &self.fact }
    }

    fn page(&mut self) -> &mut NativePageWait {
        let Fact::PageWait(page) = &mut self.fact else { unreachable!() };
        page
    }

    fn paired_with(mut self, poll: Option<DiagnosticCaptureRef>) -> Self {
        self.source.paired_with = poll.clone();
        self.scope = Fact::PageWaitTargetsScope { database_writable: Some(true), original_activity: poll };
        self
    }
}

fn writers(poll: &Poll) -> (PageWaitWriterFocus<MssqlActivityPoint>, PageRead) {
    let (mut focus, context, observation) = writer();
    focus.waiter.participant.parent = poll.receipts[0].clone();
    focus.candidates[0].parent = poll.receipts[1].clone();
    let page = observation.page.unwrap();
    let scope = Fact::FocusedPageWaitScope { result: Box::new(found_for(focus.waiter.clone(), &page)) };
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    let read = PageRead { source, scope, reference: focus.page.clone(), fact: Fact::PageWait(page) };
    (focus, read)
}

fn found_for(
    focus: ActivityWaitFocus<MssqlActivityPoint>,
    page: &NativePageWait,
) -> ActivityWaitFocusResult<MssqlActivityPoint> {
    ActivityWaitFocusResult {
        focus,
        observed_from: page.observed_from.clone(),
        observed_until: page.observed_until.clone(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    }
}

fn holders(poll: &Poll) -> (PageTaskHolderFocus<MssqlActivityPoint>, PageRead) {
    let (mut focus, context, observation) = holder();
    focus.participant.parent = poll.receipts[0].clone();
    let mut page = observation.page.unwrap();
    page.observed_from = focus.task.observed_at.clone();
    page.observed_until = focus.original_observed_until.clone();
    page.task_wait = Some(focus.task.clone());
    let source = ActivitySource::read(&context, &focus.task.observed_at, 1);
    let scope = Fact::ReadableSecondaryRecoveryScope;
    let read = PageRead { source, scope, reference: focus.page.clone(), fact: Fact::PageWait(page) };
    (focus, read.paired_with(Some(poll.capture())))
}

#[test]
fn possible_writers_are_read_only_after_the_poll_and_the_page_that_name_them() {
    let poll = Poll::new();
    let (focus, read) = writers(&poll);
    let question = Question::PageWaitWriters { focus: Box::new(focus.clone()) };
    let selected = Fact::PageWaitWritersSelection(Box::new(focus.clone()));
    let answered = Fact::PageWaitWritersScope { focus: Box::new(focus.clone()), database_writable: Some(true) };
    let shown = |poll: &Poll, read: Option<&PageRead>| {
        let shown = poll.proves(&question, read);
        assert_eq!(poll.proves(&selected, read), shown, "the read asks what the question asks");
        assert_eq!(poll.proves(&answered, read), shown, "the answer is to that question");
        shown
    };
    assert!(shown(&poll, Some(&read)));
    assert!(!shown(&poll, None), "nobody found the page");
    for built in [question.built_from(), selected.built_from(), answered.built_from()] {
        let from = built.unwrap();
        assert_eq!(from.poll, poll.capture());
        assert_eq!(from.selection.later_row(), Some(&focus.page));
    }

    let mut alone = poll.clone();
    alone.rows.pop();
    alone.receipts.pop();
    alone.source = ActivitySource::read(&writer().1, SEEN_AT, 1);
    assert!(!shown(&alone, Some(&read)), "the poll has no session 43");

    let mut elsewhere = read.clone();
    elsewhere.page().observed_address.as_mut().unwrap().page_id += 1;
    assert!(!shown(&poll, Some(&elsewhere)), "another page");
    let mut of_a_task = read.clone();
    of_a_task.page().task_wait = holder().0.task.into();
    assert!(!shown(&poll, Some(&of_a_task)), "a task of the request waited, and not the request");
    let mut no_page = read.clone();
    no_page.fact = Fact::ReadableSecondaryRecoveryScope;
    assert!(!shown(&poll, Some(&no_page)));
}

/// The same question as the host makes it from the page and the poll. After a restart the numbers of the sessions begin again,
/// so another run of the server says nothing about the one that waits.
#[test]
fn who_can_have_written_the_page_is_asked_only_in_the_run_that_saw_the_waiter() {
    let poll = Poll::new();
    let (focus, mut read) = writers(&poll);
    let (source, page) = (read.source.clone(), read.page().clone());
    let plan = |poll: &Poll| {
        let poll = frame(&poll.source, &poll.rows, &poll.receipts, poll.complete);
        PageWaitWriterFocus::plan(&source, &page, &focus.page, &focus.waiter, &poll)
    };
    let FocusPlan::Ready(asked) = plan(&poll).unwrap() else { panic!("the poll names a possible writer") };
    let sessions = asked.candidates.iter().map(|one| one.key.session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(sessions, ["42", "43"], "the one that waits can have written it as well");

    // It lost the row of the waiter. In the same run that is a gap, and in another one it was never there.
    let mut cut = poll.clone();
    cut.complete = false;
    cut.rows.remove(0);
    cut.receipts.remove(0);
    assert!(matches!(plan(&cut).unwrap(), FocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable)));
    cut.source.snapshot.epoch = Some("another-run".into());
    assert!(plan(&cut).is_err());
}

/// The page names the task, and only the poll knows its request.
#[test]
fn a_task_belongs_to_the_request_that_the_poll_saw_at_its_statement() {
    let poll = Poll::new();
    let read = holders(&poll).1;
    let asked = |poll: &Poll, read: &PageRead| {
        let Fact::PageWait(page) = &read.fact else { unreachable!() };
        coordinator(&read.source, page, &frame(&poll.source, &poll.rows, &poll.receipts, poll.complete))
    };
    let FocusPlan::Ready(request) = asked(&poll, &read).unwrap() else { panic!("the poll has the request") };
    assert_eq!((&request.original, &request.parent), (&poll.rows[0], &poll.receipts[0]));

    for (in_the_poll, at_the_page) in [(None, Some(true)), (Some(true), None), (None, None)] {
        let (mut poll, mut read) = (poll.clone(), read.clone());
        poll.source.snapshot.database_writable = in_the_poll;
        read.source.snapshot.database_writable = at_the_page;
        let unknown = asked(&poll, &read).unwrap();
        let expected = FocusPlan::Unavailable(DiagnosticAnalysisIssue::EvidenceUnavailable);
        assert_eq!(unknown, expected, "{in_the_poll:?} {at_the_page:?}");
    }
    let mut on_a_secondary = read.clone();
    on_a_secondary.source.snapshot.database_writable = Some(false);
    assert_eq!(asked(&poll, &on_a_secondary).unwrap(), FocusPlan::Unavailable(DiagnosticAnalysisIssue::SourceChanged));

    let with = |change: fn(&mut MssqlActivityPoint)| {
        let mut poll = poll.clone();
        change(&mut poll.rows[0]);
        poll.receipts = receipts(&poll.source, &poll.rows);
        asked(&poll, &holders(&poll).1)
    };
    assert!(matches!(with(|_| ()), Ok(FocusPlan::Ready(_))));
    assert!(with(|row| row.scope = ActivityScopeBasis::SessionDatabase).is_err(), "only its session was there");
    let another_statement = |row: &mut MssqlActivityPoint| {
        row.statement_identity = Some(NativeIdentity::new("the-next-statement"));
    };
    assert!(with(another_statement).is_err());
}

#[test]
fn a_page_counts_for_a_waiter_only_if_its_read_was_for_that_waiter() {
    let poll = Poll::new();
    let (focus, read) = writers(&poll);
    let question = Question::PageWaitWriters { focus: Box::new(focus.clone()) };
    let page = read.clone().page().clone();

    let mut another = focus.waiter.clone();
    another.participant.original_observed_at = "2026-11-13T09:59:58Z".into();
    let mut for_another = read.clone();
    for_another.scope = Fact::FocusedPageWaitScope { result: Box::new(found_for(another, &page)) };
    assert!(!poll.proves(&question, Some(&for_another)));

    assert!(poll.proves(&question, Some(&read.clone().paired_with(None))), "somebody asked about the whole database");
    let paired = read.clone().paired_with(Some(poll.capture()));
    assert!(poll.proves(&question, Some(&paired)));
    let mut on_a_secondary = paired;
    on_a_secondary.source.snapshot.database_writable = Some(false);
    assert!(!poll.proves(&question, Some(&on_a_secondary)), "the database had another role by then");
    let mut other = poll.capture();
    other.manifest_sha256 = digest(b"another poll").into();
    assert!(!poll.proves(&question, Some(&read.clone().paired_with(Some(other)))));
    let mut of_no_page = read;
    of_no_page.scope = Fact::ReadableSecondaryRecoveryScope;
    assert!(!poll.proves(&question, Some(&of_no_page)));
}

#[test]
fn a_task_and_its_page_come_from_a_read_for_tasks() {
    let poll = Poll::new();
    let (focus, read) = holders(&poll);
    let question = Question::PageTaskHolders { focus: Box::new(focus.clone()) };
    let selected = Fact::PageTaskHoldersSelection(Box::new(focus.clone()));
    let answered = Fact::PageTaskHoldersScope { focus: Box::new(focus.clone()), database_writable: Some(true) };
    let shown = |poll: &Poll, read: Option<&PageRead>| {
        let shown = poll.proves(&question, read);
        assert_eq!(poll.proves(&selected, read), shown);
        assert_eq!(poll.proves(&answered, read), shown);
        shown
    };
    assert!(shown(&poll, Some(&read)));
    assert!(shown(&poll, Some(&read.clone().paired_with(None))), "a person can read the pages of a whole database");
    assert!(!shown(&poll, None));
    let from = question.built_from().unwrap();
    assert_eq!((from.poll, from.selection.later_row()), (poll.capture(), Some(&focus.page)));

    let mut for_a_request = read.clone();
    for_a_request.scope = writers(&poll).1.scope;
    assert!(!shown(&poll, Some(&for_a_request)));
    let mut other = poll.capture();
    other.manifest_sha256 = digest(b"another poll").into();
    assert!(!shown(&poll, Some(&read.clone().paired_with(Some(other)))));
    let mut next_task = read.clone();
    next_task.page().task_wait.as_mut().unwrap().execution_context_id += 1;
    assert!(!shown(&poll, Some(&next_task)));
    let mut later = poll.clone();
    later.source.snapshot.at = "2026-11-13T09:59:58Z".into();
    (later.source.snapshot.observed_from, later.source.snapshot.observed_until) =
        (later.source.snapshot.at.clone(), later.source.snapshot.at.clone());
    assert!(!shown(&later, Some(&read)), "the request was seen at another moment");
}

#[test]
fn the_tasks_of_a_poll_are_asked_about_with_exactly_the_requests_that_it_saw() {
    let poll = Poll::new();
    let (focus, context, named) = poll.tasks();
    assert_eq!(named.named.len(), 2);
    let question = |context: &NativeReadContext, named: &AskedRequests| Question::PageWaitTasks {
        focus: Box::new(focus.clone()),
        original_context: Box::new(context.clone()),
        original_requests: named.clone(),
    };
    let selected = |context: &NativeReadContext, named: &AskedRequests| Fact::PageWaitTasksSelection {
        activity: poll.capture(),
        original_context: Box::new(context.clone()),
        original_requests: named.clone(),
    };
    let answered =
        Fact::PageWaitTargetsScope { database_writable: Some(true), original_activity: Some(poll.capture()) };
    let shown = |poll: &Poll, context: &NativeReadContext, named: &AskedRequests| {
        let shown = poll.proves(&question(context, named), None);
        assert_eq!(poll.proves(&selected(context, named), None), shown);
        shown
    };
    assert!(shown(&poll, &context, &named));
    assert!(poll.proves(&answered, None));
    let page = holders(&poll).1;
    assert!(!question(&context, &named).is_shown_by_row(&page.row()), "it goes back to a poll and to no page");
    assert!(!answered.is_shown_by_row(&page.row()));
    for from in
        [question(&context, &named).built_from(), selected(&context, &named).built_from(), answered.built_from()]
    {
        let from = from.unwrap();
        assert_eq!((from.poll, from.selection.later_row()), (poll.capture(), None));
    }

    let mut omitted = named.clone();
    omitted.named.retain(|request| request.key == focus.original.key);
    assert!(!shown(&poll, &context, &omitted), "session 43 is missing");
    let earlier = NativeReadContext { observed_from: "2026-11-13T09:59:58Z".into(), ..context.clone() };
    assert!(!shown(&poll, &earlier, &named), "another read");

    let mut cut = poll.clone();
    cut.complete = false;
    assert!(!shown(&cut, &context, &named), "nobody knows who else ran");
    assert!(!poll.proves(&Fact::ReadableSecondaryRecoveryScope, None));
    assert!(!cut.proves(&answered, None));
    let mut of_the_server = poll.clone();
    of_the_server.source.snapshot.scope = MeasurementScope::Server;
    assert!(!of_the_server.proves(&answered, None), "a poll of every database");
}

#[test]
fn an_answer_about_one_request_names_the_poll_that_says_who_blocked_it() {
    let poll = Poll::new();
    let (focus, read) = writers(&poll);
    let from = read.scope.built_from().unwrap();
    assert_eq!((from.poll, from.selection.later_row()), (poll.capture(), None));
    assert!(poll.proves(&read.scope, None));
    let mut next_statement = poll.clone();
    next_statement.rows[0].statement_identity = Some(NativeIdentity::new("the-next-statement"));
    next_statement.receipts = receipts(&next_statement.source, &next_statement.rows);
    assert!(!next_statement.proves(&read.scope, None));

    let asked = Question::PageWait { focus: Box::new(focus.waiter), waiters: None };
    assert!(asked.built_from().is_none(), "the host checks a single row of a poll itself");
    assert!(!poll.proves(&asked, None));
    let alone = read.paired_with(None).scope;
    assert!(alone.built_from().is_none(), "nobody asked for a poll");
}

/// The collector opens an incident from this signal, and the read of the page and the poll have to show the same task.
#[test]
fn a_waiting_task_opens_an_incident_only_with_the_page_and_the_poll_that_show_it() {
    let poll = Poll::new();
    let (focus, read) = holders(&poll);
    let signal = MssqlDiagnosticSignal::from_task(&focus).unwrap();
    assert!(poll.proves(&signal, Some(&read)));
    let mut on_a_secondary = poll.clone();
    on_a_secondary.source.snapshot.database_writable = Some(false);
    assert!(!on_a_secondary.proves(&signal, Some(&read)), "the poll saw the database in another role");
    let mut other = poll.capture();
    other.manifest_sha256 = digest(b"another poll").into();
    assert!(!poll.proves(&signal, Some(&read.paired_with(Some(other)))), "the page was read after another poll");
}

/// The session of a request can come from another database than the request itself.
#[test]
fn only_the_requests_that_work_where_the_poll_looked_are_asked_about() {
    let mut poll = Poll::new();
    let asked = |poll: &Poll| poll.tasks().2.named.iter().map(|one| one.key.session.id.clone()).collect::<Vec<_>>();
    assert_eq!(asked(&poll), ["42", "43"]);
    poll.rows[1].scope = culprit_model::ActivityScopeBasis::SessionDatabase;
    poll.receipts = receipts(&poll.source, &poll.rows);
    assert_eq!(asked(&poll), ["42"]);
}
