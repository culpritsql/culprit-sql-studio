use super::*;
use crate::{
    activity::session_context::{MssqlSessionContext, MssqlSessionTimeTokens},
    request_work::mssql_request_statement_identity,
    test_support::page_waits::{reference, request},
};
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole,
    identity::SessionLifecycle,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_protocol::{
    DiagnosticCaptureRef, NativeRecordIdentity, activity::ActivitySessionContext, query_definitions::PlanDefinition,
};

const HASH: &str = "0123456789ABCDEF";
const TEXT: &str = "0900AB";
const BATCH: &str = "0200CD";

fn at(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

fn live(at: &UtcInstant) -> LiveStatement<'_> {
    LiveStatement {
        at,
        statement_handle: Some(TEXT),
        context: Some("2"),
        object: Some("0"),
        code_handle: Some(BATCH),
        query_hash: Some(HASH),
    }
}

/// A query that was first compiled at ten.
fn query(id: u32, changes: &[(&str, &str)]) -> NativeQueryIdentity {
    let mut qualifiers: BTreeMap<String, String> = [
        ("context_settings_id", "2"),
        ("object_id", "0"),
        ("query_hash", HASH),
        ("initial_compile_at", "2026-08-02T10:00:00Z"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .into();
    qualifiers.extend(changes.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())));
    NativeQueryIdentity { query_id: id.to_string(), qualifiers }
}

fn stored(identity: &NativeQueryIdentity) -> StoredStatement<'_> {
    StoredStatement { identity, statement_handle: Some(TEXT), batch_handle: None }
}

#[test]
fn a_statement_is_exactly_the_query_with_its_text_settings_object_and_batch() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], false), StoredMatch::Exact(0));
    let of_batch = StoredStatement { batch_handle: Some(BATCH), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_batch], false), StoredMatch::Exact(0));
    let of_another = StoredStatement { batch_handle: Some("0200EE"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[of_another], false), StoredMatch::Family(vec![0]));
    for other in [[("context_settings_id", "3")], [("object_id", "917578307")], [("query_hash", "FFFFFFFFFFFFFFFF")]] {
        let other = query(42, &other);
        assert_eq!(match_stored(&live(&now), &[stored(&other)], false), StoredMatch::Family(vec![0]), "{other:?}");
        assert_eq!(match_stored(&live(&now), &[stored(&other), stored(&own)], false), StoredMatch::Exact(1));
    }
}

#[test]
fn a_hash_alone_names_a_family_and_never_one_query() {
    let now = at("2026-08-02T11:00:00Z");
    let own = query(41, &[]);
    let without_handle = LiveStatement { statement_handle: None, context: None, ..live(&now) };
    assert_eq!(match_stored(&without_handle, &[stored(&own)], true), StoredMatch::Family(vec![0]));
    let not_asked = StoredStatement { statement_handle: None, ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[not_asked], true), StoredMatch::Family(vec![0]));
    let another_text = StoredStatement { statement_handle: Some("0900AC"), ..stored(&own) };
    assert_eq!(match_stored(&live(&now), &[another_text], true), StoredMatch::Family(vec![0]));
}

#[test]
fn what_the_poll_does_not_know_leaves_the_queries_of_one_text_open() {
    let now = at("2026-08-02T11:00:00Z");
    let (batch, module) = (query(41, &[]), query(42, &[("object_id", "917578307")]));
    let unknown_object = LiveStatement { object: None, ..live(&now) };
    let both = [stored(&batch), stored(&module)];
    assert_eq!(match_stored(&unknown_object, &both, true), StoredMatch::Several(vec![0, 1]));
    assert_eq!(match_stored(&unknown_object, &both[..1], true), StoredMatch::Family(vec![0]), "others can be missing");
}

/// The way a statement is parameterized also tells queries apart, and no poll shows it.
#[test]
fn two_queries_that_fit_completely_are_several() {
    let now = at("2026-08-02T11:00:00Z");
    let (one, other) = (query(41, &[]), query(42, &[]));
    let both = [stored(&one), stored(&other)];
    assert_eq!(match_stored(&live(&now), &both, true), StoredMatch::Several(vec![0, 1]));
    let again = [stored(&one), stored(&one)];
    assert_eq!(match_stored(&live(&now), &again, true), StoredMatch::Exact(1), "two reads of the same query");
}

#[test]
fn a_query_that_was_compiled_later_is_not_the_statement() {
    let now = at("2026-08-02T09:59:59Z");
    let own = query(41, &[]);
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), StoredMatch::NoMatch, "it was compiled later");
    let now = at("2026-08-02T10:00:00Z");
    assert_eq!(match_stored(&live(&now), &[stored(&own)], true), StoredMatch::Exact(0));
}

#[test]
fn nothing_found_is_no_match_only_after_everything_was_read_and_with_something_to_look_for() {
    let now = at("2026-08-02T11:00:00Z");
    assert_eq!(match_stored(&live(&now), &[], true), StoredMatch::NoMatch);
    assert_eq!(match_stored(&live(&now), &[], false), StoredMatch::Unknown);
    let nameless = LiveStatement { statement_handle: None, query_hash: None, ..live(&now) };
    assert_eq!(match_stored(&nameless, &[], true), StoredMatch::Unknown);
    let mut incomplete = query(41, &[]);
    incomplete.qualifiers.remove("object_id");
    assert_eq!(match_stored(&live(&now), &[stored(&incomplete)], false), StoredMatch::Unknown);
}

#[test]
fn a_plan_ran_only_if_its_hash_is_the_one_that_ran() {
    let now = at("2026-08-02T11:00:00Z");
    let plan = |first: &str| NativePlanIdentity {
        plan_id: "7".into(),
        query: query(41, &[]),
        qualifiers: [("plan_hash".into(), "00000000000000AA".into()), ("initial_compile_at".into(), first.into())]
            .into(),
    };
    let known = plan("2026-08-02T10:30:00Z");
    assert_eq!(plan_link(&live(&now), Some("00000000000000AA"), &known), DerivedPlanLink::Running);
    assert_eq!(plan_link(&live(&now), Some("00000000000000AB"), &known), DerivedPlanLink::Historical);
    assert_eq!(plan_link(&live(&now), None, &known), DerivedPlanLink::Historical);
    let later = plan("2026-08-02T11:30:00Z");
    assert_eq!(plan_link(&live(&now), Some("00000000000000AA"), &later), DerivedPlanLink::Historical);
}

const SEEN_AT: &str = "2026-08-02T11:00:00Z";
const PLAN: &str = "00000000000000AA";
/// A batch, and the procedure 917578307 of database 5.
const CODES: [&str; 2] = ["0200CD", "030005004322B136"];

fn receipt(ordinal: u32) -> DiagnosticEvidenceRef {
    reference(NativeRecordIdentity::Activity(request("61").key), ordinal)
}

fn unread() -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
}

/// What a case saved of a session that a poll saw at eleven.
fn participant(code: &str, statement_handle: Option<&str>) -> DerivedParticipant {
    let mut row = request("61");
    row.query_hash = Some(HASH.into());
    row.statement_identity = mssql_request_statement_identity(code, 0, -1, 5);
    let native = MssqlSessionContext {
        native_state: "running".into(),
        login_established: true,
        tds_protocol_version: None,
        elapsed_ms: None,
        session_database_id: None,
        session_database_name: None,
        request_database_id: None,
        times: MssqlSessionTimeTokens {
            login_without_offset: row.key.session.generation.clone(),
            last_request_start_without_offset: None,
            last_request_end_without_offset: None,
        },
        has_current_request: true,
        request_connection_id: None,
        idle_connection: None,
        request: Some(MssqlRequestExecution {
            transaction_id: None,
            nest_level: None,
            statement_handle: statement_handle.map(Into::into),
            statement_context: Some("2".into()),
            plan_hash: Some(PLAN.into()),
            reserved_memory_bytes: None,
        }),
        transaction: None,
    };
    row.session_context = Some(Box::new(ActivitySessionContext {
        lifecycle: SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(native)),
    }));
    DerivedParticipant::from_activity(&row, [DerivedParticipantRole::HeadBlocker], SEEN_AT, Some(false), receipt(0))
}

fn definition(identity: NativeQueryIdentity, handles: &[(&str, &str)]) -> QueryDefinition {
    QueryDefinition {
        id: digest(identity.query_id.as_bytes()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity,
        variant_family: None,
        context: handles.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect(),
        context_available: true,
        source_text_bytes: None,
        sql: unread(),
    }
}

fn plan(id: &str, query: &NativeQueryIdentity, hash: &str, compiled_at: &str) -> PlanDefinition {
    PlanDefinition {
        id: digest(id.as_bytes()),
        identity: NativePlanIdentity {
            plan_id: id.into(),
            query: query.clone(),
            qualifiers: [(PLAN_HASH.into(), hash.into()), (COMPILED_AT.into(), compiled_at.into())].into(),
        },
        query_definition_id: None,
        engine_version: None,
        native_properties: BTreeMap::new(),
        source_text_bytes: None,
        plan: unread(),
    }
}

fn look_up(
    participant: &DerivedParticipant,
    database: &str,
    queries: &[QueryDefinition],
    plans: &[PlanDefinition],
    complete: bool,
) -> Option<DerivedHistoryMatch> {
    let queries: Vec<_> = queries.iter().zip(1..).map(|(query, ordinal)| (query, receipt(ordinal))).collect();
    let plans: Vec<_> = plans.iter().zip(100..).map(|(plan, ordinal)| (plan, receipt(ordinal))).collect();
    let recorded = RecordedDefinitions { database, capture: &capture(), queries: &queries, plans: &plans, complete };
    find_in_history(participant, participant.statements[0].statement(), &recorded)
}

fn capture() -> DiagnosticCaptureRef {
    receipt(0).capture_ref()
}

#[test]
fn a_saved_statement_finds_its_query_and_the_plan_that_ran() {
    let own = query(41, &[]);
    let queries = [
        definition(query(42, &[]), &[(STATEMENT_HANDLE, "0900AC")]),
        definition(own.clone(), &[(STATEMENT_HANDLE, TEXT)]),
    ];
    let plans = [
        plan("7", &own, "00000000000000AB", "2026-08-02T10:10:00Z"),
        plan("8", &own, "00000000000000AC", "2026-08-02T10:20:00Z"),
        plan("9", &own, PLAN, "2026-08-02T10:00:00Z"),
        plan("6", &query(42, &[]), PLAN, "2026-08-02T10:00:00Z"),
    ];
    let found = look_up(&participant(CODES[0], Some(TEXT)), "sample", &queries, &plans, false);
    let Some(DerivedHistoryMatch::Exact { query: found, plans, evidence }) = found else { panic!("{found:?}") };
    assert_eq!(found, own);
    let shown: Vec<_> = plans.iter().map(|plan| (plan.identity.plan_id.as_str(), plan.link)).collect();
    use DerivedPlanLink::{Historical, Running};
    assert_eq!(shown, [("9", Running), ("8", Historical), ("7", Historical)]);
    assert_eq!(plans[0].plan_hash.as_deref(), Some(PLAN));
    assert_eq!(evidence, [receipt(2), receipt(102), receipt(101), receipt(100)]);
}

/// The handle of the code says whether the statement belongs to a batch or to which procedure.
#[test]
fn the_same_text_in_a_procedure_is_another_query() {
    let of_batch = definition(query(41, &[]), &[(STATEMENT_HANDLE, TEXT)]);
    let of_procedure = definition(query(42, &[("object_id", "917578307")]), &[(STATEMENT_HANDLE, TEXT)]);
    let both = [of_batch, of_procedure];
    for (code, own) in CODES.into_iter().zip(["41", "42"]) {
        let found = look_up(&participant(code, Some(TEXT)), "sample", &both, &[], false);
        let Some(DerivedHistoryMatch::Exact { query, .. }) = found else { panic!("{code}: {found:?}") };
        assert_eq!(query.query_id, own);
    }
}

#[test]
fn a_statement_without_a_handle_is_at_most_one_of_a_family() {
    let queries: Vec<_> = (0..10).map(|id| definition(query(40 + id, &[]), &[(STATEMENT_HANDLE, TEXT)])).collect();
    let found = look_up(&participant(CODES[0], None), "sample", &queries, &[], true);
    let Some(DerivedHistoryMatch::Family { queries: shown, omitted_queries, evidence }) = found else {
        panic!("{found:?}")
    };
    assert_eq!((shown.len(), omitted_queries, evidence.len()), (8, 2, 8));
    let found = look_up(&participant(CODES[0], Some(TEXT)), "sample", &queries, &[], true);
    assert!(matches!(found, Some(DerivedHistoryMatch::Ambiguous { omitted_queries: 2, .. })), "{found:?}");
}

#[test]
fn only_the_whole_history_of_the_database_it_ran_in_can_lack_a_statement() {
    let seen = participant(CODES[0], Some(TEXT));
    let own = [definition(query(41, &[]), &[(STATEMENT_HANDLE, TEXT)])];
    assert_eq!(look_up(&seen, "sample", &[], &[], false), None);
    let nothing = Some(DerivedHistoryMatch::NoMatch { captures: vec![capture()] });
    assert_eq!(look_up(&seen, "sample", &[], &[], true), nothing);
    assert_eq!(look_up(&seen, "another", &own, &[], true), None);
    let mut elsewhere = seen.clone();
    elsewhere.sightings[0].database = None;
    assert_eq!(look_up(&elsewhere, "sample", &own, &[], true), None, "nobody knows where it ran");
    let mut unseen = seen;
    unseen.sightings.clear();
    assert_eq!(look_up(&unseen, "sample", &own, &[], true), None);
}
