//! A saved incident carries its participants with their receipts, and shows no value of the customer.
use super::{DerivedIncident, description, incident, reference};
use culprit_model::{
    ActivityKey, NativeIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole},
    identity::NativeActivityIdentity,
    plan::{ActivityClient, DefinitionPayload},
    redact::REDACTED_PLACEHOLDER,
};
use culprit_protocol::{
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    derived_diagnosis::participants::{
        DerivedActor, DerivedHistoryMatch, DerivedNarrowing, DerivedParticipant, DerivedParticipantStatement,
        DerivedStatement, DerivedStatementIdentity, DerivedUnproven,
    },
};

fn holder() -> DerivedParticipant {
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "g1".into() };
    let key = ActivityKey { session: named("61"), request: Some(named("0")), transaction: None };
    let mut holder = DerivedParticipant::new(Some(DerivedActor::Activity(key)), [DerivedParticipantRole::Holder]);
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
fn narrowed(object: &str, native_kind: &str) -> DerivedParticipant {
    let mut holder = holder();
    let statements = holder.statements.drain(..).map(|statement| statement.statement().clone()).collect();
    let evidence = vec![reference("original")];
    holder.narrowed.push(DerivedNarrowing { object: object.into(), statements, checked: 1, shown_by: None, evidence });
    holder.unproven = Some(DerivedUnproven::UntestedLock { native_kind: native_kind.into() });
    holder
}

fn with(participant: DerivedParticipant) -> DerivedIncident {
    let mut row = incident();
    row.participants.add(participant).unwrap();
    row.attribution_status = DerivedAttributionStatus::ActorOnly;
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
        row.attribution_status = claimed;
        assert!(!row.is_valid(), "{claimed:?}");
    }
    row.attribution_status = DerivedAttributionStatus::Unestablished;
    assert!(row.is_valid());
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

#[test]
fn a_shared_case_shows_no_value_of_the_few_statements_that_can_have_the_lock() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    let shared = |object: &str, native_kind: &str| {
        let mut row = with(narrowed(object, native_kind));
        assert!(serde_json::to_string(&row).unwrap().contains("private-canary"));
        row.redact_for_grammar(grammar).unwrap();
        assert!(row.is_valid());
        assert!(!serde_json::to_string(&row).unwrap().contains("private-canary"));
        let entry = &row.participants.entries[0];
        let statement = &entry.narrowed[0].statements[0];
        assert!(statement.sql.is_available() && statement.code.as_ref().unwrap().batch().unwrap().is_available());
        (entry.narrowed[0].object.clone(), entry.unproven.clone().unwrap())
    };
    let kind = |native_kind: &str| DerivedUnproven::UntestedLock { native_kind: native_kind.into() };
    assert_eq!(shared("dbo.orders", "KEY RANGE"), ("dbo.orders".into(), kind("KEY RANGE")));
    let hidden = (REDACTED_PLACEHOLDER.into(), kind(REDACTED_PLACEHOLDER));
    assert_eq!(shared("= 'private-canary'", "KEY: 7:1 (private-canary)"), hidden);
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
    assert!(!format!("{:?}", read.participants.entries[0].client).contains("private-canary"));
    row.redact_for_grammar(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar()).unwrap();
    assert!(!serde_json::to_string(&row).unwrap().contains("private-canary"));
    assert!(row.is_valid());
}
