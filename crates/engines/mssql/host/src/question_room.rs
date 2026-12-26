//! Whether the largest question of each kind fits into the file of its capture. The collector writes that file before it
//! asks. If a question doesn't fit, nobody asks it, and the incident never says what it was meant to find out.

use super::activity_routes::page_targets::{holder_focus, polled_request, writer_focus};
use culprit_admission::durable_fs;
use culprit_collector::{capture_binding::ManifestWithBinding, collection_files::MAX_MANIFEST_BYTES};
use culprit_core::telemetry::EngineFocus;
use culprit_core::telemetry::{
    ActivityRequestFocus, CollectionManifest, CollectionRequest, CollectionSelection, CurrentExecutionPrerequisite,
    DiagnosticFocus, DiagnosticInvestigationLineage, MssqlDiagnosticFocus, MssqlPrerequisite, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, ClientName, Counter, Digest,
    plan::{ActivityClient, DefinitionPayload, REDACTION_VERSION},
};
use culprit_mssql::{
    plan_cache::runtime::CachedStatementLocator,
    request_work::{
        compiler::{MAX_FOCUSED_COMPILER_GATEWAYS, focus::ActivityCompilationAdmissionFocusResult},
        execution_profile::MssqlParallelExchangeWait,
        page_waits::{
            capture::{ActivityRequestSelector, AskedRequests, MAX_ASKED_REQUESTS},
            writers::MAX_PAGE_WAIT_WRITER_CANDIDATES,
        },
    },
    source_read::{
        named_statement::{MemoryRequests, NamedStatement, StatementShare, fixture::asked_after_answer},
        statement_definitions::MAX_SELECTED_STATEMENTS,
    },
};
use culprit_mssql_portable::{
    capture::MssqlQuestion,
    reports::focus::{CompilationAdmissionMembership, FocusSourceState},
};
use culprit_protocol::{
    CollectionStatus, CollectionStop, CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext,
    ReferenceCoverage,
    activity::{
        ActivityWaitClass, AskedChain, ChainAnswer, ChainMember, MAX_ACTIVITY_FRAME_OBSERVATIONS, MAX_ANSWER_BYTES,
        MAX_CHAIN_MEMBERS, MAX_QUESTION_TEXT_BYTES,
    },
};
use serde::Serialize;

/// SQL Server's own columns end at 128 characters, and one of them takes up to three bytes.
const LONGEST_NAME: usize = 3 * 128;
/// What each statement of a read cost, the files, and the sources that were read. The follow-up of a real server with a
/// full chain had 25 KB of it.
const COSTS_AND_FILES: usize = 30 * 1024;
/// What has to be left of the file.
const MARGIN: usize = 4 * 1024;

fn longest() -> String {
    "字".repeat(LONGEST_NAME / 3)
}

/// The same request with every name as long as SQL Server allows. The fixtures have it from the answer about its page, which
/// has its text. A question has it from a poll.
async fn widest(mut focus: ActivityRequestFocus) -> ActivityRequestFocus {
    let name = || Some(ClientName::from(longest()));
    let row = &mut focus.original;
    row.statement = polled_request().await.statement;
    assert!(!row.statement.is_available(), "a poll of SQL Server records no text");
    row.database = Some(longest());
    let CollectionTarget::Database(target) = &mut focus.target else { panic!("a request runs in a database") };
    target.database = longest();
    row.client = Some(ActivityClient { application: name(), user: name(), host: name() });
    if let Some(session) = &mut row.session_context {
        session.client_library = name();
    }
    if let Some(resource) = row.wait.as_mut().and_then(|wait| wait.identified_resources.first_mut()) {
        resource.native.id = "r".repeat(256);
    }
    focus
}

/// The same request with as much text as a question takes along. Other engines record it, and they ask some of the same
/// questions.
fn with_text(mut focus: ActivityRequestFocus) -> ActivityRequestFocus {
    focus.original.statement = cut_text(MAX_QUESTION_TEXT_BYTES - "\"\"".len());
    focus
}

/// A text as a reader saves it, with everything that can stand beside it. The version is the only one that anybody writes,
/// and no reader takes another.
fn cut_text(length: usize) -> DefinitionPayload {
    let text = "x".repeat(length);
    let saved = DefinitionPayload::Available {
        sha256: Digest::sha256(text.as_bytes()),
        text,
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: Some(true),
        is_cut: true,
    };
    assert!(saved.is_valid());
    saved
}

/// What the answer says beside its question, at most.
fn largest_answer(focus: &DiagnosticFocus) -> usize {
    let identities = |count: usize| count * 512;
    match focus {
        DiagnosticFocus::Blocking { .. } => MAX_ANSWER_BYTES,
        DiagnosticFocus::CurrentRequestWork { .. } | DiagnosticFocus::RecordedExecution { .. } => identities(2),
        DiagnosticFocus::Engine(EngineFocus::Mssql(focus)) => match focus {
            // The page, the memory and the gateways stand in the rows of the capture. This is what everybody ran whom the
            // question names.
            MssqlDiagnosticFocus::PageWait { .. } | MssqlDiagnosticFocus::CompilationAdmission { .. } => {
                MAX_ANSWER_BYTES
            }
            // With the statements that it names. Each has the handles of its text and its plan, and two requests.
            MssqlDiagnosticFocus::RequestMemory { .. } => {
                MAX_ANSWER_BYTES + identities(2 + 2 * MAX_SELECTED_STATEMENTS)
            }
            MssqlDiagnosticFocus::PageWaitWriters { .. }
            | MssqlDiagnosticFocus::PageTaskHolders { .. }
            | MssqlDiagnosticFocus::PageWaitTasks { .. } => identities(4),
        },
        // What it found is in the rows of the capture. Only the statements stand in the answer again, each with its row.
        DiagnosticFocus::SourceRead { focus } => {
            let SourceReadPrerequisite::Mssql(earlier) = &focus.prerequisite else { return identities(4) };
            earlier
                .statements()
                .map_or(identities(4), |statements| written(&statements) + identities(5 + 2 * statements.len()))
        }
    }
}

/// How many requests of an earlier answer a source read takes along. Each kind takes one at most, beside receipts and
/// names, and so do the kinds of the other engines. A kind that takes a list needs a limit of its own, and its largest
/// question belongs into this test. The question about statements is one of these.
fn requests_taken_along(earlier: &MssqlPrerequisite) -> usize {
    match earlier {
        MssqlPrerequisite::ObservedCurrentExecutionRequest(_)
        | MssqlPrerequisite::ObservedClientOutputWait { .. }
        | MssqlPrerequisite::ObservedEndedRequest { .. } => 1,
        MssqlPrerequisite::CompilationAdmission { .. }
        | MssqlPrerequisite::ObservedLogRateWait
        | MssqlPrerequisite::ObservedCleanupBoundary { .. }
        | MssqlPrerequisite::ObservedQueryHistoryFailure { .. }
        | MssqlPrerequisite::ObservedWorkerQueue
        | MssqlPrerequisite::AnsweredStatements { .. }
        | MssqlPrerequisite::ObservedAllocation { .. }
        | MssqlPrerequisite::ObservedCurrentRequestPlan { .. } => 0,
    }
}

fn poll_of(request: &ActivityRequestFocus) -> NativeReadContext {
    NativeReadContext {
        target: request.target.clone(),
        partition: request.partition.clone(),
        observed_from: request.original_observed_at.clone(),
        observed_until: request.original_observed_at.clone(),
        database_writable: request.database_writable,
    }
}

/// The names of a request of a poll at their longest.
fn longest_selector(request: &ActivityRequestFocus) -> ActivityRequestSelector {
    let statement = culprit_mssql_portable::Handle::from("F".repeat(128))
        .identity("sys.dm_exec_requests.sql_handle")
        .qualified("database_id", i16::MAX.to_string())
        .qualified("statement_start_offset", i32::MAX.to_string())
        .qualified("statement_end_offset", i32::MAX.to_string());
    let mut key = request.original.key.clone();
    key.session.id = i16::MAX.to_string();
    ActivityRequestSelector { key, statement_identity: statement }
}

fn written(value: &impl Serialize) -> usize {
    durable_fs::json_bytes(value, usize::MAX).unwrap().len()
}

/// The size of the file with the question, written as the collector writes it.
fn size_of_question(focus: &DiagnosticFocus, poll: &NativeReadContext) -> usize {
    let mut intent = super::saved::page_wait_investigation();
    intent.focus = focus.clone();
    let selection = match focus {
        DiagnosticFocus::SourceRead { focus } => {
            let execution = LocalResourceReadScope::from_context(poll).unwrap().into();
            CollectionSelection::SourceRead { focus: focus.clone(), execution: Box::new(execution) }
        }
        _ => focus.activity_selection().unwrap(),
    };
    let manifest = CollectionManifest {
        format_version: culprit_protocol::EXPORT_FORMAT_VERSION,
        capture: CaptureIdentity {
            observation_id: "0".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "0".repeat(32),
                owner_epoch: u64::MAX.to_string(),
                sequence: u64::MAX.to_string(),
            }),
        },
        started_at: "2026-11-13T11:00:00.123456789Z".into(),
        finished_at: Some("2026-11-13T11:00:00.123456789Z".into()),
        request: CollectionRequest {
            subject: CollectionSubject::Database,
            selection,
            budget: intent.qualification.budget().clone(),
        },
        investigation: Some(DiagnosticInvestigationLineage { intent_key: Digest::sha256(b"largest question"), intent }),
        description: None,
        status: CollectionStatus::Incomplete(CollectionStop::Pending),
        source_queries: u32::MAX,
        read_metrics: None,
        stopped_read: None,
        directory_synced: true,
        files: vec![],
        references: ReferenceCoverage::default(),
    };
    written(&ManifestWithBinding { manifest: &manifest, local_saved_binding: None })
}

/// The size of the file with the question and what the answer repeats of it, which is everything except its lists.
fn size_of(focus: &DiagnosticFocus, poll: &NativeReadContext) -> usize {
    let mut repeated = focus.clone();
    match &mut repeated {
        DiagnosticFocus::Blocking { chain, .. } => *chain = AskedChain::none(),
        DiagnosticFocus::Engine(EngineFocus::Mssql(focus)) => match focus {
            MssqlDiagnosticFocus::PageWait { waiters: list, .. }
            | MssqlDiagnosticFocus::RequestMemory { others: list, .. }
            | MssqlDiagnosticFocus::CompilationAdmission { waiters: list, .. } => *list = None,
            MssqlDiagnosticFocus::PageWaitTasks { original_requests, .. } => original_requests.named.clear(),
            MssqlDiagnosticFocus::PageWaitWriters { .. } | MssqlDiagnosticFocus::PageTaskHolders { .. } => (),
        },
        _ => (),
    }
    size_of_question(focus, poll) + written(&repeated)
}

/// The rows of the capture name the gateways, so a server with many resource pools takes no more room than any other.
#[tokio::test]
async fn a_compile_answer_with_every_gateway_and_everybodys_texts_fits_into_the_file_of_its_capture() {
    let mut waiter = widest(writer_focus().await.waiter.participant).await;
    let wait = waiter.original.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::CompilationAdmission);
    wait.native_type = Some("RESOURCE_SEMAPHORE_QUERY_COMPILE".into());
    wait.identified_resources.clear();
    assert!(waiter.is_valid());
    let waiters = AskedChain::of((1..=2 * MAX_CHAIN_MEMBERS).map(|session| {
        let mut other = waiter.original.clone();
        other.key.session.id = session.to_string();
        ChainMember::of(&other)
    }));
    let answers = waiters.members.iter().map(|member| {
        let mut answer = ChainAnswer::about(member);
        answer.statement = cut_text(MAX_QUESTION_TEXT_BYTES);
        answer
    });
    let said = waiter.take_answers(&waiters, answers.collect(), vec![]);
    assert!(said.answers.iter().filter(|answer| answer.statement.is_available()).count() > 5, "{said:?}");
    let answer = ActivityCompilationAdmissionFocusResult {
        focus: waiter.clone(),
        observed_from: waiter.original_observed_at.clone(),
        observed_until: waiter.original_observed_at.clone(),
        source: FocusSourceState::Matched,
        membership: CompilationAdmissionMembership::Observed,
        gateways: MAX_FOCUSED_COMPILER_GATEWAYS as u32,
        waiters: Some(said),
    };
    assert!(answer.is_valid());
    assert!(answer.answers(Some(&waiters)));
    let question = DiagnosticFocus::own(MssqlDiagnosticFocus::CompilationAdmission {
        focus: Box::new(waiter.clone()),
        waiters: Some(waiters),
    });
    let used = size_of_question(&question, &poll_of(&waiter)) + written(&answer) + COSTS_AND_FILES;
    assert!(used + MARGIN <= MAX_MANIFEST_BYTES, "{used} of {MAX_MANIFEST_BYTES}");
}

#[tokio::test]
async fn the_largest_question_of_every_kind_fits_into_the_file_of_its_capture() {
    let mut writers = writer_focus().await;
    let participant = widest(writers.waiter.participant.clone()).await;
    writers.waiter.participant = participant.clone();
    writers.candidates = vec![writers.candidates[0].clone(); MAX_PAGE_WAIT_WRITER_CANDIDATES];
    let mut holders = holder_focus().await;
    holders.participant = widest(holders.participant).await;
    let waiter = writers.waiter.clone();
    let everybody = AskedChain::of(std::iter::repeat_n(ChainMember::of(&participant.original), 2 * MAX_CHAIN_MEMBERS));
    let request = || Box::new(participant.clone());
    let of_any_engine = || Box::new(with_text(participant.clone()));
    let poll = poll_of(&participant);
    let requests = AskedRequests {
        named: vec![longest_selector(&participant); MAX_ASKED_REQUESTS],
        left_out: MAX_ACTIVITY_FRAME_OBSERVATIONS as u32,
    };
    let earlier = MssqlPrerequisite::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite {
        observation: Box::new(participant.parent.clone()),
        request: request(),
        observed_until: participant.original_observed_at.clone(),
        exchange_wait: Some(MssqlParallelExchangeWait::Consumer),
    });
    assert_eq!(requests_taken_along(&earlier), 1, "no other earlier answer takes more along");
    let source_read = |question, earlier| {
        let focus = SourceReadFocus {
            basis: Box::new(participant.parent.clone()),
            target: participant.target.clone(),
            question: SourceReadQuestion::Mssql(question),
            prerequisite: SourceReadPrerequisite::Mssql(earlier),
        };
        DiagnosticFocus::SourceRead { focus: Box::new(focus) }
    };
    let handle = || format!("0x{}", "F".repeat(128)).into();
    let statement = CachedStatementLocator {
        database_id: u32::MAX,
        plan_handle: handle(),
        sql_handle: handle(),
        statement_start_bytes: u32::MAX,
        statement_end_bytes: i32::MAX,
    };
    let share = MemoryRequests {
        requests: u32::MAX,
        kibibytes: Counter::new(u64::MAX),
        largest: Some(longest_selector(&participant).key),
    };
    let had = StatementShare::QueryMemory { holding: share.clone(), waiting: share };
    let statement = NamedStatement { locator: statement, had };
    let ended = MssqlPrerequisite::ObservedEndedRequest { request: request(), statement: Box::new(statement.clone()) };
    let statements = asked_after_answer(vec![statement; MAX_SELECTED_STATEMENTS]);
    let questions = [
        DiagnosticFocus::Blocking { focus: of_any_engine(), chain: everybody.clone() },
        DiagnosticFocus::CurrentRequestWork { focus: of_any_engine() },
        DiagnosticFocus::own(MssqlDiagnosticFocus::PageWait {
            focus: Box::new(waiter),
            waiters: Some(everybody.clone()),
        }),
        DiagnosticFocus::own(MssqlDiagnosticFocus::PageWaitWriters { focus: Box::new(writers) }),
        DiagnosticFocus::own(MssqlDiagnosticFocus::PageTaskHolders { focus: Box::new(holders) }),
        DiagnosticFocus::own(MssqlDiagnosticFocus::RequestMemory { focus: request(), others: Some(everybody.clone()) }),
        DiagnosticFocus::own(MssqlDiagnosticFocus::CompilationAdmission { focus: request(), waiters: Some(everybody) }),
        DiagnosticFocus::own(MssqlDiagnosticFocus::PageWaitTasks {
            focus: request(),
            original_context: Box::new(poll.clone()),
            original_requests: requests,
        }),
        source_read(MssqlQuestion::CurrentExecutionProfile, earlier),
        source_read(MssqlQuestion::StatementDefinitions, statements),
        source_read(MssqlQuestion::StatementDefinitions, ended),
    ];
    let left = questions.iter().map(|question| {
        let answer = largest_answer(question);
        let used = size_of(question, &poll) + answer + COSTS_AND_FILES;
        (question.selector(), MAX_MANIFEST_BYTES as i64 - used as i64)
    });
    let left = left.collect::<Vec<_>>();
    println!("{left:#?}");
    assert!(left.iter().all(|(_, left)| *left >= MARGIN as i64), "{left:#?}");
}
