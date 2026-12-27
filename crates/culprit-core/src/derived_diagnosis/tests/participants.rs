//! A saved incident carries its participants with their receipts, and shows no value of the customer.
use super::{DerivedIncident, capture, description, incident, reference};
use culprit_model::{
    ActivityKey, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus, DerivedParticipantRole, DerivedSessionState},
    identity::NativeActivityIdentity,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable, digest},
    redact::REDACTED_PLACEHOLDER,
};
use culprit_protocol::{
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    derived_diagnosis::{
        ListedStatements,
        participants::{
            DerivedActor, DerivedHistoryMatch, DerivedNarrowing, DerivedParticipant, DerivedParticipantStatement,
            DerivedReason, DerivedRelation, DerivedSighting, DerivedSightingWait, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementSupport, DerivedUnproven, DerivedWaitResource, DerivedWhen,
        },
    },
};

fn noon() -> DerivedWhen {
    DerivedWhen::look("2020-01-01T12:00:00Z")
}

fn holder() -> DerivedParticipant {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "g1".into() };
    let key = ActivityKey { session: named("61"), request: Some(named("0")), transaction: None };
    let actor = Some(DerivedActor::Activity(key));
    let mut holder = DerivedParticipant::new(actor, noon(), [DerivedParticipantRole::Holder]);
    holder.evidence.push(reference("original"));
    holder.statements.push(DerivedParticipantStatement::Current {
        statement: DerivedStatement {
            code: Some(RequestCode {
                identity: CodeIdentity::new(NativeIdentity::new("handle")),
                content: CodeContent::Batch {
                    text: DefinitionPayload::from_redacted_text("SELECT 1; SELECT N'private-canary'".into()),
                },
                phase: CodePhase::Unknown,
            }),
            identity: Some(DerivedStatementIdentity::Native(NativeIdentity::new("handle"))),
            ..DerivedStatement::new(DefinitionPayload::from_redacted_text("SELECT N'private-canary'".into()))
        },
    });
    holder
}

/// Neither what is no name of an object nor what is no word for a kind belongs into its place.
fn narrowed(object: &str, native_kind: &str, lock: &str) -> DerivedParticipant {
    let mut holder = holder();
    let statements = holder.statements.drain(..).map(|statement| statement.statement().clone()).collect();
    let evidence = vec![reference("original")];
    let held = Some(DerivedWaitResource::Lock { lock: lock.into() });
    let relations = vec![DerivedRelation { held, ..DerivedRelation::at(noon()) }];
    let object = object.into();
    holder.narrowed.push(DerivedNarrowing { object, statements, checked: 1, shown_by: None, relations, evidence });
    holder.unproven_because(DerivedUnproven::UntestedLock { native_kind: native_kind.into() })
}

fn with(participant: DerivedParticipant) -> DerivedIncident {
    let mut row = incident();
    row.case.participants.add(participant).unwrap();
    row.case.status = DerivedAttributionStatus::ActorOnly;
    row
}

#[test]
fn a_saved_incident_keeps_its_participants_and_claims_no_more_than_they_support() {
    let mut row = with(holder());
    assert!(row.is_valid());
    assert_eq!(serde_json::from_value::<DerivedIncident>(serde_json::to_value(&row).unwrap()).unwrap(), row);
    // It may say less than its content holds, and never more.
    for claimed in [
        DerivedAttributionStatus::CandidatesOnly,
        DerivedAttributionStatus::PartConfirmed,
        DerivedAttributionStatus::StatementConfirmed,
    ] {
        row.case.status = claimed;
        assert!(!row.is_valid(), "{claimed:?}");
    }
    row.case.status = DerivedAttributionStatus::Unestablished;
    assert!(row.is_valid());
}

/// One row of the server has one content and one place. Two receipts that disagree can't both be right.
#[test]
fn a_saved_incident_refuses_two_receipts_that_contradict_each_other() {
    let first = reference("original");
    let citing = |second| {
        let mut row = with(holder());
        row.case.participants.entries[0].evidence.push(second);
        row
    };
    assert!(citing(reference("later")).is_valid(), "a record may recur across distinct captures");

    let mut changed_body = first.clone();
    changed_body.payload_sha256 = digest(b"changed payload").into();
    let mut moved_row = first;
    moved_row.row_ordinal = 1;
    let mut conflicting_capture = moved_row.clone();
    conflicting_capture.record_id = digest(b"another record").into();
    conflicting_capture.manifest_sha256 = digest(b"another manifest").into();
    for second in [changed_body, moved_row, conflicting_capture] {
        assert!(second.is_valid());
        assert!(!citing(second).is_valid());
    }
}

/// Everybody on the server shares its workers, so the session can work in another database than the incident's.
#[test]
fn a_participant_of_a_shared_resource_keeps_the_member_that_it_ran_on() {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-server"),
        native: NativeIdentity::new("native-instance"),
    };
    let on = |member_id: String| {
        let mut row = with(holder());
        let actor = &mut row.case.participants.entries[0].actor;
        let Some(DerivedActor::Activity(key)) = actor.take() else { unreachable!() };
        *actor = Some(DerivedActor::Shared { member_id, member_kind: member.kind, key });
        row
    };
    let row = on(member.telemetry_id().unwrap());
    assert!(row.is_valid());
    assert_eq!(serde_json::from_value::<DerivedIncident>(serde_json::to_value(&row).unwrap()).unwrap(), row);
    assert!(!on(String::new()).is_valid(), "a session number means nothing without its server");
}

#[test]
fn a_participant_can_only_rest_on_what_the_analysis_read() {
    assert!(with(holder()).fits_description(&description()));
    let mut unread = holder();
    unread.evidence[0] = reference("another");
    let row = with(unread);
    assert!(row.is_valid() && !row.fits_description(&description()));

    let mut searched = holder();
    let DerivedParticipantStatement::Current { statement } = &mut searched.statements[0] else { unreachable!() };
    statement.history = Some(DerivedHistoryMatch::NoMatch { captures: vec![reference("another").capture_ref()] });
    let row = with(searched);
    assert!(row.is_valid() && !row.fits_description(&description()));
}

/// The collector remembers what a poll saw, and the analysis of a later original uses it without reading that poll.
#[test]
fn a_case_can_rest_on_what_the_collector_had_kept_if_it_says_so() {
    let mut unread = holder();
    unread.evidence[0] = reference("poll");
    let mut row = with(unread);
    let [poll, other] = ["poll", "other"].map(capture);
    row.case.name_kept([&other]);
    assert!(row.case.kept_captures.is_empty(), "it cites nothing of this one");
    assert!(!row.fits_description(&description()));
    row.case.name_kept([&other, &poll, &poll]);
    assert_eq!(row.case.kept_captures, std::slice::from_ref(&poll));
    assert!(row.fits_description(&description()));
    assert_eq!(serde_json::from_value::<DerivedIncident>(serde_json::to_value(&row).unwrap()).unwrap(), row);

    // What an earlier answer had read has to be named as that answer's, and what was kept hasn't.
    let earlier = incident();
    row.take_over_from(&earlier, &description());
    assert_eq!(row.earlier, None);
    row.case.name_kept([]);
    row.take_over_from(&earlier, &description());
    assert_eq!(row.earlier.as_ref().unwrap().captures, std::slice::from_ref(&poll));

    row.earlier = None;
    for named in [vec![poll.clone(), poll.clone()], vec![poll, other]] {
        row.case.kept_captures = named;
        assert!(!row.is_valid(), "each one once, and only those that the case cites");
    }
}

#[test]
fn a_shared_case_shows_no_value_of_the_few_statements_that_can_have_the_lock() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    let shared = |object: &str, native_kind: &str, lock: &str| {
        let mut row = with(narrowed(object, native_kind, lock));
        assert!(serde_json::to_string(&row).unwrap().contains("private-canary"));
        row.redact_for_grammar(grammar).unwrap();
        assert!(row.is_valid());
        assert!(!serde_json::to_string(&row).unwrap().contains("private-canary"));
        let entry = &row.case.participants.entries[0];
        let statement = &entry.narrowed[0].statements[0];
        assert!(statement.sql.is_available() && statement.code.as_ref().unwrap().batch().unwrap().is_available());
        let held = entry.narrowed[0].relations[0].held.clone().unwrap();
        (entry.narrowed[0].object.clone(), entry.unproven[0].reason.clone(), held)
    };
    let kind = |native_kind: &str| DerivedUnproven::UntestedLock { native_kind: native_kind.into() };
    let lock = |lock: &str| DerivedWaitResource::Lock { lock: lock.into() };
    let named = ("dbo.orders".into(), kind("KEY RANGE"), lock("KEY RANGE"));
    assert_eq!(shared("dbo.orders", "KEY RANGE", "KEY RANGE"), named);
    let hidden = (REDACTED_PLACEHOLDER.into(), kind(REDACTED_PLACEHOLDER), lock(REDACTED_PLACEHOLDER));
    let of_a_row = "KEY: 7:1 (private-canary)";
    assert_eq!(shared("= 'private-canary'", of_a_row, of_a_row), hidden);
}

/// The server kept the whole last batch of an idle session and named no statement in it. Every list, the archive's column
/// and every alert show this text, so it's masked like any other SQL, and nobody calls the batch responsible.
#[test]
fn the_whole_last_batch_of_an_idle_session_is_shown_without_its_values_and_only_as_a_suspicion() {
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
    let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    let mut statement = holder().statements.remove(0).statement().clone();
    (statement.sql, statement.identity) = (unread, None);
    let text = "BEGIN TRANSACTION; UPDATE dbo.orders SET note = N'private-canary' WHERE id = 7341";
    statement.code.as_mut().unwrap().content =
        CodeContent::Batch { text: DefinitionPayload::from_redacted_text(text.into()) };
    let why = DerivedStatementSupport::LastRequestChangesObject;
    let support = vec![DerivedReason { why, relations: vec![DerivedRelation::at(noon())] }];
    let mut idle = holder();
    idle.statements = vec![DerivedParticipantStatement::Supported { statement, support }];
    let mut row = with(idle);
    row.case.status = DerivedAttributionStatus::CandidatesOnly;
    assert!(row.is_valid());

    row.redact_for_grammar(roster.require(&engine).unwrap().grammar()).unwrap();
    assert!(row.is_valid());
    let everything = serde_json::to_string(&row).unwrap();
    assert!(!everything.contains("private-canary") && !everything.contains("7341"), "{everything}");
    let first = |row: &DerivedIncident| match row.ranked().statements {
        Some(ListedStatements::First(statement)) => statement,
        other => panic!("{other:?}"),
    };
    let shown = first(&row);
    assert_eq!(shown.kind, AnsweredStatementKind::SupportedBatch);
    assert!(shown.sql.as_ref().unwrap().contains("UPDATE dbo.orders SET note = "), "{shown:?}");
    assert_eq!(row.answer().statement.unwrap().sql, shown.sql);

    // Not even a case that claims too much makes more of it.
    row.case.status = DerivedAttributionStatus::StatementConfirmed;
    assert!(!row.is_valid());
    assert_eq!(first(&row).kind, AnsweredStatementKind::SupportedBatch);
}

#[test]
fn a_reader_sees_neither_a_value_nor_a_password_of_a_participant() {
    let mut named = holder();
    named.client = Some(ActivityClient {
        application: Some(serde_json::from_value("App=orders;Pwd=private-canary".into()).unwrap()),
        ..ActivityClient::default()
    });
    let mut row = with(named);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut read = row.clone();
    read.refresh_for_reader().unwrap();
    assert!(!format!("{:?}", read.case.participants.entries[0].client).contains("private-canary"));
    row.redact_for_grammar(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar()).unwrap();
    assert!(!serde_json::to_string(&row).unwrap().contains("private-canary"));
    assert!(row.is_valid());
}

/// Nobody could read its SQL. What it waited for and whose session it is are all there is to say, and all of it stays.
#[test]
fn a_session_without_sql_is_saved_with_its_client_and_what_it_waited_for() {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "g1".into() };
    let key = ActivityKey { session: named("73"), request: Some(named("0")), transaction: None };
    let actor = Some(DerivedActor::Activity(key));
    let mut waiting = DerivedParticipant::new(actor, noon(), [DerivedParticipantRole::Affected]);
    waiting.client = Some(ActivityClient {
        application: Some("orders-worker".into()),
        user: Some("orders_app".into()),
        host: Some("orders-host".into()),
    });
    waiting.sightings.push(DerivedSighting {
        observed_at: "2020-01-01T12:00:00Z".into(),
        waited: Some(true),
        state: Some(DerivedSessionState::Waiting),
        native_state: None,
        command: None,
        database: None,
        elapsed_ms: None,
        last_request_started_ms: None,
        last_request_ended_ms: None,
        logged_in_ms: None,
        reserved_memory_bytes: None,
        held: None,
        wait: Some(DerivedSightingWait {
            wait_type: Some("LCK_M_X".into()),
            resources: vec![],
            elapsed_ms: Some(culprit_model::Counter::new(900)),
        }),
        waiters: None,
        transaction: None,
        evidence: reference("original"),
    });
    let mut row = with(waiting);
    row.case.status = DerivedAttributionStatus::Unestablished;
    let roster = culprit_portable_roster::builtin_roster();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    row.redact_for_grammar(grammar).unwrap();
    row.refresh_for_reader().unwrap();
    assert!(row.is_valid());
    let [saved] = row.case.participants.entries.as_slice() else { panic!("one session") };
    assert!(saved.statements.is_empty());
    let saved = serde_json::to_string(saved).unwrap();
    for shown in ["73", "orders-worker", "orders_app", "orders-host", "LCK_M_X", "900"] {
        assert!(saved.contains(shown), "{shown}: {saved}");
    }
}
