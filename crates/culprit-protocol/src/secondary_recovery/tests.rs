use super::*;
use crate::{
    SourcePartition,
    activity::focused_requests::{Point, named_request, request_of_a_server},
};
use culprit_model::{
    DatabaseIdentity, SharedResourceIdentity, SharedResourceKind, coverage::SourceState, plan::digest,
};

const FROM: &str = "2026-11-13T10:00:05Z";
const UNTIL: &str = "2026-11-13T10:00:06Z";

/// Some servers say in each answer which database it's about and that it takes no writes.
struct Endpoint<const NAMES_ITS_ROLE: bool>;

impl<const NAMES_ITS_ROLE: bool> RecoveryEndpoint for Endpoint<NAMES_ITS_ROLE> {
    const NAMES_ITS_ROLE: bool = NAMES_ITS_ROLE;
    fn observed_at(&self) -> &str {
        FROM
    }
    fn accepts<Focus>(_: &RecoveryWindow<'_, Focus>, _: Option<(&Self, &Self)>) -> bool {
        true
    }
    fn blocking_readers(&self, _: &Self, _: &NativeActivityIdentity) -> Vec<RecoveryReaderEvidence> {
        vec![]
    }
}

struct Asked {
    parent: DiagnosticEvidenceRef,
    key: ActivityKey,
    statement: NativeIdentity,
    database_writable: Option<bool>,
}

impl RecoveryFocus for Asked {
    fn original_recovery_request(&self, _: &NativeReadContext) -> Option<RecoveryRequest<'_>> {
        Some(RecoveryRequest {
            parent: &self.parent,
            key: &self.key,
            statement: &self.statement,
            observed_at: FROM,
            database_writable: self.database_writable,
        })
    }
}

fn server(epoch: &str) -> SourcePartition {
    let member = SharedResourceIdentity {
        engine: culprit_model::EngineId::from_static("made-up"),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("one"),
    };
    SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) }
}

/// A read of a database with this role, or without one a read of its whole server.
fn read(database_writable: Option<bool>) -> NativeReadContext {
    let partition = server("started");
    let member = partition.member().unwrap().clone();
    let target = match database_writable {
        Some(_) => DatabaseIdentity::server(member.engine, "orders", "db.example.test", 1000, None).into(),
        None => CollectionTarget::Shared(member),
    };
    NativeReadContext { target, partition, database_writable, observed_from: FROM.into(), observed_until: UNTIL.into() }
}

fn is_valid<const NAMES_ITS_ROLE: bool>(read_from: Option<bool>, polled: Option<bool>) -> bool {
    let request = named_request(true);
    SecondaryRecoveryPoint::<Asked, Endpoint<NAMES_ITS_ROLE>> {
        context: read(read_from),
        focus: Box::new(Asked {
            parent: request.parent,
            key: request.original.key,
            statement: NativeIdentity::new("read orders"),
            database_writable: polled,
        }),
        observed_at: FROM.into(),
        checked_until: UNTIL.into(),
        binding: FocusedRequestBinding::ParticipantMissing,
        membership: FocusedRequestMembership::NotObserved,
        request_end: BlockingRequestState::NotRead,
        before: None,
        after: None,
    }
    .is_valid()
}

/// A database that takes writes has no redo that somebody could block.
#[test]
fn an_answer_about_the_redo_comes_from_a_database_without_writes_or_from_a_server_that_names_the_role() {
    let (writable, secondary, whole_server) = (Some(true), Some(false), None);
    assert!(is_valid::<false>(secondary, secondary) && is_valid::<true>(secondary, secondary));
    assert!(!is_valid::<false>(writable, secondary), "it takes writes now");
    assert!(!is_valid::<false>(secondary, writable), "it took writes when the request was seen");
    assert!(is_valid::<true>(whole_server, whole_server));
    assert!(!is_valid::<false>(whole_server, whole_server), "nobody says which role its database has");
}

#[test]
fn only_a_request_that_reads_from_a_secondary_justifies_the_question_about_the_redo() {
    let reads = |request, answer: bool| {
        let seen = answer.then(|| Box::new(named_request(true).parent));
        SecondaryReader::<Point> { request: Box::new(request), seen }.reads_from_a_secondary()
    };
    let of_a_database = |writable| ActivityRequestFocus { database_writable: Some(writable), ..named_request(true) };
    assert!(reads(of_a_database(false), false));
    assert!(!reads(of_a_database(false), true), "the poll said it, so nobody asked");
    assert!(!reads(of_a_database(true), false));
    assert!(reads(request_of_a_server("started"), true));
    assert!(!reads(request_of_a_server("started"), false), "the poll of a server names no role");
}

#[test]
fn an_answer_counts_only_for_an_engine_that_can_be_asked_about_the_redo() {
    let basis = named_request(true).parent;
    let mut result = basis.capture_ref();
    result.capture.observation_id = "answer".into();
    result.source_scope_id = digest(b"question");
    assert!(result.is_source_result_for(&basis));
    for role in [Some(false), None] {
        let answer = ReadableSecondaryRecoveryAnswer {
            basis: basis.clone(),
            basis_context: NativeReadContext { observed_until: FROM.into(), ..read(role) },
            result: result.clone(),
            result_context: read(role),
            source_state: SourceState::Empty,
            gets_restores: None,
            observation: None,
        };
        assert!(answer.is_valid_for(|_| true), "{role:?}");
        assert!(!answer.is_valid_for(|_| false), "{role:?}");
        let no_replay = ReadableSecondaryRecoveryAnswer {
            source_state: SourceState::NotApplicable,
            gets_restores: Some(true),
            ..answer.clone()
        };
        assert!(no_replay.is_valid_for(|_| true), "{role:?}");
        let both = ReadableSecondaryRecoveryAnswer { gets_restores: Some(true), ..answer };
        assert!(!both.is_valid_for(|_| true), "a database with a replay gets no restores");
    }
}
