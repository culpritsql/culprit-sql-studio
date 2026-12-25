//! Whether the largest question of each kind fits into the file of its capture. The collector writes that file before it
//! asks. If a question doesn't fit, nobody asks it, and the incident never says what it was meant to find out.

use super::activity_routes::page_targets::{holder_focus, writer_focus};
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_admission::durable_fs;
use culprit_collector::{capture_binding::ManifestWithBinding, collection_files::MAX_MANIFEST_BYTES};
use culprit_core::telemetry::{
    ActivityRequestFocus, CollectionManifest, CollectionRequest, DiagnosticFocus, DiagnosticInvestigationLineage,
    MssqlDiagnosticFocus,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, ClientName, Digest,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::request_work::{
    compiler::MAX_FOCUSED_COMPILER_GATEWAYS, page_waits::writers::MAX_PAGE_WAIT_WRITER_CANDIDATES,
};
use culprit_protocol::{
    CollectionStatus, CollectionStop, CollectionSubject, ReferenceCoverage,
    activity::{AskedChain, ChainMember, MAX_ANSWER_BYTES, MAX_CHAIN_MEMBERS},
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

/// The same request with every name as long as SQL Server allows. The made-up one comes from the read of a page, which
/// shows its text. A question comes from a poll, and a poll of SQL Server records none.
fn widest(mut focus: ActivityRequestFocus) -> ActivityRequestFocus {
    let name = || Some(ClientName::from(longest()));
    let row = &mut focus.original;
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    row.database = Some(longest());
    row.client = Some(ActivityClient { application: name(), user: name(), host: name() });
    if let Some(session) = &mut row.session_context {
        session.client_library = name();
    }
    if let Some(resource) = row.wait.as_mut().and_then(|wait| wait.identified_resources.first_mut()) {
        resource.native.id = "r".repeat(256);
    }
    focus
}

/// What the answer says beside its question, at most. None if the question can be longer than the file: it then is refused
/// before anybody asks, and the test of its kind proves that.
fn largest_answer(focus: &DiagnosticFocus) -> Option<usize> {
    let identities = |count: usize| count * 512;
    match focus {
        DiagnosticFocus::Blocking { .. } => Some(MAX_ANSWER_BYTES),
        DiagnosticFocus::CurrentRequestWork { .. } | DiagnosticFocus::RecordedExecution { .. } => Some(identities(2)),
        DiagnosticFocus::Mssql(focus) => match focus {
            MssqlDiagnosticFocus::PageWait { .. }
            | MssqlDiagnosticFocus::PageWaitWriters { .. }
            | MssqlDiagnosticFocus::PageTaskHolders { .. }
            | MssqlDiagnosticFocus::RequestMemory { .. } => Some(identities(4)),
            MssqlDiagnosticFocus::CompilationAdmission { .. } => Some(identities(MAX_FOCUSED_COMPILER_GATEWAYS)),
            // It names every waiting request of a poll.
            MssqlDiagnosticFocus::PageWaitTasks { .. } => None,
        },
        // It carries what an earlier read had found.
        DiagnosticFocus::SourceRead { .. } => None,
    }
}

fn written(value: &impl Serialize) -> usize {
    durable_fs::json_bytes(value, usize::MAX).unwrap().len()
}

/// The size of the file, written as the collector writes it. The answer repeats the question, except the chain.
fn size_of(focus: &DiagnosticFocus) -> usize {
    let mut intent = investigation_fixture().intent;
    intent.focus = focus.clone();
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
            selection: focus.activity_selection().unwrap(),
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
    let manifest = written(&ManifestWithBinding { manifest: &manifest, local_saved_binding: None });
    let mut repeated = focus.clone();
    if let DiagnosticFocus::Blocking { chain, .. } = &mut repeated {
        *chain = AskedChain::none();
    }
    manifest + written(&repeated)
}

#[tokio::test]
async fn the_largest_question_of_every_kind_fits_into_the_file_of_its_capture() {
    let mut writers = writer_focus().await;
    let participant = widest(writers.waiter.participant.clone());
    writers.waiter.participant = participant.clone();
    writers.candidates = vec![writers.candidates[0].clone(); MAX_PAGE_WAIT_WRITER_CANDIDATES];
    let mut holders = holder_focus().await;
    holders.participant = widest(holders.participant);
    let waiter = writers.waiter.clone();
    let everybody = std::iter::repeat_n(ChainMember::of(&participant.original), 2 * MAX_CHAIN_MEMBERS);
    let request = || Box::new(participant.clone());
    let questions = [
        DiagnosticFocus::Blocking { focus: request(), chain: AskedChain::of(everybody) },
        DiagnosticFocus::CurrentRequestWork { focus: request() },
        DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWait { focus: Box::new(waiter) }),
        DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus: Box::new(writers) }),
        DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus: Box::new(holders) }),
        DiagnosticFocus::Mssql(MssqlDiagnosticFocus::RequestMemory { focus: request() }),
        DiagnosticFocus::Mssql(MssqlDiagnosticFocus::CompilationAdmission { focus: request() }),
    ];
    let left = questions.iter().map(|question| {
        let answer = largest_answer(question).expect("one that always fits");
        let used = size_of(question) + answer + COSTS_AND_FILES;
        (question.selector(), MAX_MANIFEST_BYTES as i64 - used as i64)
    });
    let left = left.collect::<Vec<_>>();
    println!("{left:#?}");
    assert!(left.iter().all(|(_, left)| *left >= MARGIN as i64), "{left:#?}");
}
