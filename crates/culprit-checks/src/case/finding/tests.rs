use super::{RowsOfFinding, has_room_for, of_a_record, of_changed_rows, of_finding, of_recorded_work};
use crate::{
    blocking::made_up_engine::{self, ANYBODY},
    case::{CaseExplanation, JudgedExplanation, Originals, Role, Status, words},
    query_family::recorded::TEXT_RULES,
    work_share::{WorkShareDiagnosis, room::make_room},
};
use culprit_check_kit::{
    own_conditions::MeantStatement,
    share_score,
    test_support::{ScanFixture, findings, unworded_finding},
    who,
};
use culprit_model::{
    CaptureIdentity, Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, UtcInstant, WaitClass,
    derived_diagnosis::DerivedClaimKind,
    finding::{Confidence, Finding, FindingLockWait, QueryPart, Subject, SubjectKind},
    i18n::Message,
    plan::{DefinitionPayload, digest},
    request_code::NameLookup,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{FamilyBasis, RecordedWork, StatementFamily, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork},
        share::{RecordedShare, WorkMeasure},
    },
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream, batch_id,
    derived_diagnosis::{
        DefinedQuery, DerivedCase, MAX_DERIVED_SQL_BYTES,
        explanation::IncidentExplanation,
        participants::{
            DerivedHistoryMatch, DerivedPartProof, DerivedParticipantStatement as Statement, DerivedStatementIdentity,
            DerivedStatementProof, DerivedStatementSupport, DerivedWhen,
        },
        responsibility::Responsibility,
    },
    own_histories::ChangedMostRows,
};

const INSERT: &str = "INSERT INTO @parts SELECT part_id FROM app.part_tree";

fn work(calls: f64, elapsed_ms: f64, waits: &[(WaitClass, f64)]) -> RecordedWork {
    let waits = RecordedWaits { known_ms: waits.iter().copied().collect(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
    RecordedWork { calls, elapsed_ms: Some(elapsed_ms), cpu_ms: None, totals, ..RecordedWork::nothing() }
}

fn row(stream: TelemetryStream, native_key: NativeRecordIdentity, record_id: String) -> DiagnosticEvidenceRef {
    let batch_id = batch_id("made-up", stream).unwrap();
    DiagnosticEvidenceRef {
        stream,
        native_key,
        record_id: record_id.into(),
        batch_id,
        ..made_up_engine::event_receipt()
    }
}

fn measured() -> DiagnosticEvidenceRef {
    let key = NativeIdentity::new("41-7");
    row(TelemetryStream::QueryRuntime, NativeRecordIdentity::Runtime(key), digest(b"runtime"))
}

fn definition(query: &str) -> DefinedQuery {
    let id = digest(query.as_bytes());
    DefinedQuery {
        identity: NativeQueryIdentity { query_id: query.into(), qualifiers: Default::default() },
        reference: row(TelemetryStream::QueryDefinitions, NativeRecordIdentity::QueryDefinition(id.clone()), id),
        sql: DefinitionPayload::from_redacted_text(INSERT.into()),
    }
}

fn counted(query: &str) -> DefinedQuery {
    let key = NativeRecordIdentity::Operational { source: "statements".into(), key: query.into() };
    DefinedQuery {
        reference: row(TelemetryStream::OperationalSamples, key, digest(query.as_bytes())),
        ..definition(query)
    }
}

/// The hour of the first example: an insert with more than half of all run time, under two IDs.
fn insert(change: impl FnOnce(&mut StatementFamily)) -> Finding {
    let half = work(42_092.0, 1_368_334.5, &[]);
    let scan = ScanFixture::healthy()
        .query("41", INSERT, |_| {})
        .query("42", INSERT, |_| {})
        .recorded_family("0A", &[("41", half.clone()), ("42", half)], change)
        .recorded_elsewhere(&work(500_000.0, 2_233_398.0, &[]));
    share_of(scan)
}

fn share_of(scan: ScanFixture) -> Finding {
    let mut found = findings(&scan.admit(), &WorkShareDiagnosis);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

/// An update that had the most of these waits, and hardly any of the run time.
fn held_up(class: WaitClass, waited_ms: f64, elapsed_ms: f64) -> Finding {
    share_of(
        ScanFixture::healthy()
            .query("51", "UPDATE app.day_totals SET state = 1", |_| {})
            .recorded_statement("0B", &[("51", work(7_684.0, elapsed_ms, &[(class, waited_ms)]))])
            .recorded_elsewhere(&work(900_000.0, 9_000_000.0, &[(class, 1_132.0)])),
    )
}

/// The hour that the check looked at.
fn hour() -> DerivedWhen {
    DerivedWhen::measured("2026-11-13T10:00:00Z", "2026-11-13T11:00:00Z").unwrap()
}

fn judged(finding: &Finding, text: Option<DefinedQuery>) -> DerivedCase {
    of_finding(finding, &finding.facts, RowsOfFinding::of_one(text, Some(measured())), &hour(), ANYBODY, &[]).unwrap()
}

fn only(case: &DerivedCase) -> (Vec<Role>, &Statement) {
    assert!(case.is_valid(), "{case:#?}");
    let [participant] = case.participants.entries.as_slice() else { panic!("{case:#?}") };
    let [statement] = participant.statements.as_slice() else { panic!("{case:#?}") };
    assert!(participant.actor.is_none(), "a measurement of many runs names no session");
    (participant.all_roles().into_iter().collect(), statement)
}

fn said(messages: &[Message]) -> String {
    messages.iter().map(Message::render).collect::<Vec<_>>().join(" ")
}

#[test]
fn a_text_that_its_server_has_cut_is_shown_and_never_compared_with_another() {
    let finding = insert(|_| {});
    let whole = definition("41");
    let case = judged(&finding, Some(DefinedQuery { sql: whole.sql.clone().with_cut(true), ..whole.clone() }));
    assert!(only(&case).1.statement().sql.is_cut());
    assert_eq!((case.first_sql().as_deref(), case.first_whole_sql()), (Some(&*format!("{INSERT}…")), None));
    let case = judged(&finding, Some(whole));
    assert_eq!((case.first_sql().as_deref(), case.first_whole_sql()), (Some(INSERT), Some(INSERT)));
}

#[test]
fn a_statement_with_most_of_the_run_time_is_named_with_its_sql_its_queries_and_both_amounts() {
    let plan = |query: &str, plan: &str| NativePlanIdentity {
        plan_id: plan.into(),
        query: NativeQueryIdentity { query_id: query.into(), qualifiers: Default::default() },
        qualifiers: Default::default(),
    };
    let finding = insert(|family| {
        family.members[0].plans = vec![plan("41", "7"), plan("41", "8")];
        family.members[1].plans = vec![plan("42", "9")];
    });
    let case = judged(&finding, Some(definition("41")));
    assert_eq!((case.status, case.confidence.level), (Status::StatementConfirmed, finding.confidence));
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Contributor]);
    let Statement::Responsible { statement } = known else { panic!("{known:?}") };
    assert_eq!(statement.proof(), &DerivedStatementProof::MeasuredWork);
    assert_eq!(statement.evidence(), [measured(), definition("41").reference]);
    assert_eq!(case.first_whole_sql(), Some(INSERT));
    let [share] = case.impact.shares.as_slice() else { panic!("{:?}", case.impact) };
    assert_eq!((share.own, share.whole, share.calls), (2_736_669.0, 4_970_067.0, Some(84_184.0)));
    let words = said(&words::impact(&case.impact));
    for shown in ["55% of all recorded run time", "84K", "46 min of 1 h 23 min", "33 ms"] {
        assert!(words.contains(shown), "{shown}: {words}");
    }
    let history = known.statement().history.as_ref().unwrap();
    let words = said(&words::in_history(history));
    for shown in ["2 queries", "41 and 42", "7, 8 and 9"] {
        assert!(words.contains(shown), "{shown}: {words}");
    }
}

#[test]
fn a_statement_in_a_procedure_names_it_or_says_which_right_shows_its_name() {
    let words = |change: fn(&mut StatementFamily)| {
        let case = judged(&insert(change), Some(definition("41")));
        said(&words::in_history(only(&case).1.statement().history.as_ref().unwrap()))
    };
    let named = words(|family| family.members[1].object = Some("app.add_order".into()));
    assert!(named.contains(" It is in app.add_order.") && !named.contains("shows it"), "{named}");
    let hidden = words(|family| {
        for member in &mut family.members {
            let command = format!("NAME OF {}", member.query.query_id);
            member.object_lookup = Some(NameLookup { command, permission: "SEE NAMES".into() });
        }
    });
    let once = "Query 41 is in a procedure or another module whose name wasn't read. \
                NAME OF 41 shows it to a login with the right SEE NAMES.";
    assert!(hidden.contains(once) && hidden.matches("shows it").count() == 1, "{hidden}");
    assert!(!hidden.contains("It is in"), "{hidden}");
    let neither = words(|_| ());
    assert!(!neither.contains("It is in") && !neither.contains("shows it"), "{neither}");
}

#[test]
fn the_log_of_a_server_can_show_who_asked_for_what_is_wrong() {
    let identity = NativeQueryIdentity { query_id: "41".into(), qualifiers: Default::default() };
    let text = Some((0, definition("41").sql));
    let named = MeantStatement { identity, part: QueryPart::AskedForIt, text };
    let asked = of_a_record(named, measured(), None, None, DerivedWhen::look("2026-01-02T03:04:05Z")).unwrap();
    assert_eq!(asked.all_roles().into_iter().collect::<Vec<_>>(), [Role::Contributor]);
    let [Statement::Responsible { statement }] = &asked.statements[..] else { panic!("{asked:?}") };
    assert_eq!(statement.proof(), &DerivedStatementProof::AskedForIt);
}

/// Such a server has no history of its queries. It lists their texts in another read.
#[test]
fn a_statement_whose_server_only_counts_is_named_with_the_text_of_another_read() {
    let finding = insert(|_| {});
    let measured = counted("41").reference;
    let key = NativeRecordIdentity::ObjectDefinition { source: "statements".into(), key: "41".into() };
    let listed = row(TelemetryStream::ObjectDefinitions, key, digest(b"text of 41"));
    let text = DefinedQuery { reference: listed.clone(), ..definition("41") };
    let judged = |text: Option<DefinedQuery>| {
        let measured = Some(measured.clone());
        of_finding(&finding, &finding.facts, RowsOfFinding::of_one(text, measured), &hour(), ANYBODY, &[]).unwrap()
    };
    let named = judged(Some(text));
    let (roles, statement) = only(&named);
    assert_eq!((named.status, roles), (Status::StatementConfirmed, vec![Role::Contributor]));
    let Statement::Responsible { statement } = statement else { panic!("{statement:#?}") };
    assert_eq!(
        (statement.proof(), statement.evidence()),
        (&DerivedStatementProof::MeasuredWork, &[measured.clone(), listed][..])
    );
    assert_eq!(named.first_sql().as_deref(), Some(INSERT));

    let without_text = judged(None);
    assert!(!without_text.participants.is_empty() && without_text.first_sql().is_none());
}

#[test]
fn equal_hashes_name_a_likely_statement_and_confirm_none() {
    let finding = insert(|family| {
        family.id = culprit_model::workload::family::StatementId::HashOnly { hash: "0A".into(), schema: None };
        family.basis = FamilyBasis::QueryHashOnly;
        family.text_digest = None;
    });
    let case = judged(&finding, Some(definition("41")));
    assert_eq!(case.status, Status::CandidatesOnly);
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Contributor]);
    let Statement::Supported { support, .. } = known else { panic!("{known:?}") };
    assert!(matches!(&support[..], [reason] if reason.why == DerivedStatementSupport::MeasuredWork), "{support:?}");
}

#[test]
fn a_statement_that_waited_for_locks_is_the_one_that_was_held_up() {
    let case = judged(&held_up(WaitClass::Lock, 38_518.0, 46_000.0), Some(definition("51")));
    assert_eq!(case.status, Status::Unestablished);
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Affected]);
    assert!(matches!(known, Statement::Suffered { .. }), "{known:?}");
    let words = said(&words::impact(&case.impact));
    for shown in ["97% of all recorded lock waits", "38.5 s of 39.", "7.7K"] {
        assert!(words.contains(shown), "{shown}: {words}");
    }
}

#[test]
fn only_a_wait_for_something_that_others_had_makes_it_a_victim() {
    use WaitClass::*;
    let role = |class| {
        let case = judged(&held_up(class, 38_518.0, 400_000.0), Some(definition("51")));
        only(&case).0
    };
    for class in [Lock, Latch, Memory, Workers, Network] {
        assert_eq!(role(class), [Role::Affected], "{class:?}");
    }
    for class in [Storage, Io, Log, LogGovernance, Parallelism, Compilation, Rpc, Rows] {
        assert_eq!(role(class), [Role::Contributor], "{class:?}");
    }
}

#[test]
fn more_than_half_of_its_time_in_locks_makes_a_long_time_no_work_of_its_own() {
    let role = |waited_ms: f64| {
        let share = share_of(
            ScanFixture::healthy()
                .query("51", INSERT, |_| {})
                .recorded_statement("0B", &[("51", work(9.0, 60_000.0, &[(WaitClass::Lock, waited_ms)]))])
                // Others waited longer for locks, so its only main share is the one of the run time.
                .recorded_elsewhere(&work(9.0, 40_000.0, &[(WaitClass::Lock, 90_000.0)])),
        );
        let recorded = share.facts.recorded_statement.as_ref().unwrap();
        assert_eq!(recorded.shares.iter().map(|share| share.measure).collect::<Vec<_>>(), [WorkMeasure::Elapsed]);
        only(&judged(&share, Some(definition("51")))).0
    };
    assert_eq!(role(30_000.0), [Role::Contributor]);
    assert_eq!(role(30_001.0), [Role::Affected]);
}

#[test]
fn a_statement_that_waited_for_others_still_did_the_work_that_it_is_named_for() {
    for measure in WorkMeasure::WITHOUT_WAITS {
        let mut finding = held_up(WaitClass::Lock, 38_518.0, 46_000.0);
        finding.facts.recorded_statement.as_mut().unwrap().shares[0].measure = measure;
        let role = if measure == WorkMeasure::Elapsed { Role::Affected } else { Role::Contributor };
        assert_eq!(only(&judged(&finding, Some(definition("51")))).0, [role], "{measure:?}");
    }
}

#[test]
fn waits_that_nobody_recorded_make_nobody_a_victim() {
    let mut finding = insert(|_| {});
    let recorded = finding.facts.recorded_statement.as_mut().unwrap();
    recorded.statement.members[0].periods[0].work.totals.waits = None;
    recorded.shares.clear();
    let case = judged(&finding, None);
    assert_eq!(only(&case).0, [Role::Contributor], "a check that looked at its run time, with no main share");
    let mut waited = held_up(WaitClass::Lock, 38_518.0, 46_000.0);
    waited.facts.recorded_statement.as_mut().unwrap().shares.clear();
    assert_eq!(only(&judged(&waited, None)).0, [Role::Affected]);
}

#[test]
fn a_statement_has_56_kib_of_its_case_for_its_queries_and_hours() {
    let has_room = |more: usize| {
        let mut finding = insert(|_| {});
        let family = &mut finding.facts.recorded_statement.as_mut().unwrap().statement;
        family.members[0].object = Some(String::new());
        let size = serde_json::to_vec(&*family).unwrap().len();
        family.members[0].object = Some("x".repeat(56 * 1024 - size + more));
        has_room_for(finding.facts.recorded_statement.as_ref().unwrap())
    };
    assert_eq!((has_room(0), has_room(1)), (true, false));
}

#[test]
fn a_statement_with_many_plans_lists_fewer_of_them_and_keeps_its_text() {
    let mut finding = insert(|family| {
        for member in &mut family.members {
            let plan = |at: usize| NativePlanIdentity {
                plan_id: format!("{at}{}", "7".repeat(400)),
                query: member.query.clone(),
                qualifiers: Default::default(),
            };
            member.plans = (0..200).map(plan).collect();
        }
    });
    let longest = "x".repeat(MAX_DERIVED_SQL_BYTES);
    let text = || DefinedQuery { sql: DefinitionPayload::from_redacted_text(longest.clone()), ..definition("41") };
    assert!(!judged(&finding, Some(text())).is_valid(), "there is no room for all of them");
    let incident = incident_of(&finding);
    make_room(&mut finding, &has_room_for);
    let case = judged(&finding, Some(text()));
    let (_, known) = only(&case);
    let Some(DerivedHistoryMatch::Recorded { family, .. }) = &known.statement().history else { panic!("{known:?}") };
    assert_eq!(family.members.iter().map(|member| member.plans.len()).collect::<Vec<_>>(), [50, 50]);
    assert_eq!(case.first_whole_sql(), Some(longest.as_str()));
    let missing = "300 plans of the listed IDs aren't named here.";
    assert!(finding.summary.ends_with(missing), "{}", finding.summary);
    assert_eq!(said(&incident.explanation.limitations), missing);
    assert_eq!(incident.explanation.participants, judged(&finding, Some(definition("41"))).participants);
}

/// Some servers have the text in the record itself. Then the incident lists that row once.
#[test]
fn a_recorded_statement_lists_the_row_of_its_text_beside_its_record() {
    let evidence = |text_in: DiagnosticEvidenceRef| {
        let DefinedQuery { identity, sql, .. } = definition("41");
        let named = MeantStatement { identity, part: QueryPart::HadTheTrouble, text: Some((0, sql)) };
        of_a_record(named, measured(), Some(text_in), None, hour()).unwrap().evidence
    };
    let another = definition("41").reference;
    assert_eq!(evidence(another.clone()), [measured(), another]);
    assert_eq!(evidence(measured()), [measured()]);
}

/// The lock-time check looks at the waits, whatever part of the time they are.
#[test]
fn a_finding_about_lock_waits_never_blames_the_statement_that_waited() {
    let lock_wait = Some(FindingLockWait { ms: 5_000.0, versioning_candidate: false });
    let mut finding = insert(|_| {});
    finding.facts.lock_wait = lock_wait.clone();
    assert_eq!(only(&judged(&finding, Some(definition("41")))).0, [Role::Affected]);
    let mut alone = about(SubjectKind::Query, "41");
    alone.facts.lock_wait = lock_wait;
    assert_eq!(only(&judged(&alone, Some(counted("41")))).0, [Role::Affected]);
}

#[test]
fn a_query_that_failed_or_had_to_wait_is_not_blamed_for_it() {
    let mut finding = about(SubjectKind::Query, "41");
    finding.facts.query_part = Some(QueryPart::HadTheTrouble);
    let case = judged(&finding, Some(counted("41")));
    assert_eq!(case.status, Status::Unestablished);
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Affected]);
    assert!(matches!(known, Statement::Suffered { .. }), "{known:?}");
}

fn about(kind: SubjectKind, name: &str) -> Finding {
    Finding { subject: Subject { kind, name: name.into() }, ..unworded_finding() }
}

#[test]
fn a_query_that_a_check_names_for_something_else_than_its_work_is_only_what_the_check_found() {
    let finding = about(SubjectKind::Query, "41");
    let case = judged(&finding, Some(counted("41")));
    assert_eq!(case.status, Status::CandidatesOnly);
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Contributor]);
    let Statement::Supported { statement, support } = known else { panic!("{known:?}") };
    let [reason] = &support[..] else { panic!("{support:?}") };
    assert_eq!(reason.why, DerivedStatementSupport::FoundByCheck);
    assert_eq!(reason.relations[0].when, hour(), "nothing else tells when it was");
    assert!(matches!(statement.identity, Some(DerivedStatementIdentity::StatementCounters(_))));
    let of_history = judged(&finding, Some(definition("41")));
    let identity = &only(&of_history).1.statement().identity;
    assert!(matches!(identity, Some(DerivedStatementIdentity::QueryHistory(_))));
}

/// A scan, or a source that doesn't say which of its queries are one statement. The finding is about one of them, and the
/// source measured exactly that one.
#[test]
fn a_query_whose_own_work_was_measured_is_confirmed_without_the_rest_of_its_statement() {
    let mut finding = about(SubjectKind::Query, "41");
    let judged_as = |finding: &Finding, measured: Option<DiagnosticEvidenceRef>| {
        of_finding(
            finding,
            &finding.facts,
            RowsOfFinding::of_one(Some(counted("41")), measured),
            &hour(),
            who::HEAVY_STATEMENT,
            &[],
        )
        .unwrap()
    };
    finding.facts.query_part = Some(QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition });
    let case = judged_as(&finding, Some(measured()));
    assert_eq!(case.status, Status::StatementConfirmed);
    let (roles, known) = only(&case);
    assert_eq!(roles, [Role::Contributor]);
    let Statement::Responsible { statement } = known else { panic!("{known:?}") };
    assert_eq!(statement.proof(), &DerivedStatementProof::MeasuredWork);
    assert_eq!(statement.evidence(), [measured(), counted("41").reference]);
    assert_eq!(statement.relations()[0].when, hour(), "nothing else tells when it was");
    assert_eq!(case.impact.shares, [], "its check looked at something else than its run time");

    let share = insert(|_| {}).facts.recorded_statement.unwrap().shares.remove(0);
    finding.facts.query_share = Some(Box::new(share.clone()));
    assert_eq!(judged_as(&finding, Some(measured())).impact.shares, [share]);

    let no_row = judged_as(&finding, None);
    assert_eq!(
        (no_row.status, no_row.impact.shares.len()),
        (Status::CandidatesOnly, 0),
        "nothing shows how much it did"
    );
    finding.facts.query_part = Some(QueryPart::DidTheWork { basis: FamilyBasis::QueryHashOnly });
    let several = judged_as(&finding, Some(measured()));
    assert_eq!(several.status, Status::CandidatesOnly);
    assert_eq!(several.impact.shares.len(), 1, "the counter is measured even though the SQL is uncertain");
    let Statement::Supported { support, .. } = only(&several).1 else { panic!("{several:?}") };
    assert_eq!(support[0].why, DerivedStatementSupport::MeasuredWork);
}

#[test]
fn a_statement_that_a_finding_about_something_else_names_is_shown_and_not_blamed() {
    for kind in [SubjectKind::Table, SubjectKind::Index, SubjectKind::Database, SubjectKind::Setting] {
        let finding = Finding { confidence: Confidence::High, ..about(kind, "app.orders") };
        let case = of_finding(
            &finding,
            &finding.facts,
            RowsOfFinding::of_one(Some(counted("41")), Some(measured())),
            &hour(),
            ANYBODY,
            &[],
        )
        .unwrap();
        let (roles, known) = only(&case);
        assert_eq!((case.status, roles), (Status::Unestablished, vec![Role::Affected]), "{kind:?}");
        let Statement::Suffered { statement } = known else { panic!("{known:?}") };
        assert_eq!(statement.sql, counted("41").sql);
        assert_eq!(case.participants.entries[0].evidence, [counted("41").reference], "only the row that has its text");
        let of_its_subject = Responsibility::ItsSubject;
        let case = of_finding(
            &finding,
            &finding.facts,
            RowsOfFinding::of_one(Some(counted("41")), Some(measured())),
            &hour(),
            of_its_subject,
            &[],
        )
        .unwrap();
        assert!(case.confidence.reasons.is_empty(), "nobody asked who is responsible");
    }
}

/// An earlier read says what was counted before it, a later one what was counted after it.
#[test]
fn whoever_changed_the_most_rows_may_be_responsible_and_both_reads_are_kept() {
    let statement = NativeQueryIdentity { query_id: "a1".into(), qualifiers: Default::default() };
    let read = |key: &str| {
        let native = NativeRecordIdentity::Operational { source: "statements".into(), key: key.into() };
        let stream = TelemetryStream::OperationalSamples;
        let capture = CaptureIdentity { observation_id: key.into(), ..made_up_engine::event_receipt().capture };
        let batch_id = batch_id(key, stream).unwrap();
        DiagnosticEvidenceRef { capture, batch_id, ..row(stream, native, digest(key.as_bytes())) }
    };
    let (before, after) = (read("before"), read("after"));
    let (from, until) = ("2026-11-13T10:55:00Z", "2026-11-13T11:05:00Z");
    let during = culprit_model::ObservationBounds::new(from, until).unwrap();
    let most = ChangedMostRows { statement: &statement, rows: 9, of_all: 12, before: &before, after: &after, during };
    let sql = DefinitionPayload::from_redacted_text("UPDATE orders SET state = ?".into());
    let found = of_changed_rows(&most, sql.clone()).unwrap();
    let [entry] = found.participants.entries.as_slice() else { panic!("{found:?}") };
    assert!(entry.is(Role::Contributor) && entry.actor.is_none(), "no session is known: {entry:?}");
    assert_eq!(entry.evidence, [before, after]);
    let [Statement::Supported { statement: named, support }] = entry.statements.as_slice() else { panic!("{entry:?}") };
    assert_eq!(named.identity, Some(DerivedStatementIdentity::StatementCounters(statement.clone())));
    assert_eq!(named.sql, sql);
    let (rows, of_all) = (Counter::new(9), Counter::new(12));
    let why = DerivedStatementSupport::ChangedMostRows { rows, of_all };
    assert_eq!(support.iter().map(|reason| &reason.why).collect::<Vec<_>>(), [&why]);
}

#[test]
fn a_setting_is_responsible_only_by_its_own_row_and_with_high_confidence() {
    let setting = |confidence, read: DiagnosticEvidenceRef| {
        let finding = Finding { confidence, ..about(SubjectKind::Setting, "work_memory") };
        of_finding(&finding, &finding.facts, RowsOfFinding::of_one(None, Some(read)), &hour(), ANYBODY, &[]).unwrap()
    };
    let own = || {
        let key = NativeRecordIdentity::Setting {
            source: "settings".into(),
            namespace: "a".into(),
            name: "work_memory".into(),
        };
        row(TelemetryStream::SettingObservations, key, digest(b"setting"))
    };
    let case = setting(Confidence::High, own());
    assert_eq!(case.status, Status::PartConfirmed);
    let [part] = case.participants.parts.as_slice() else { panic!("{case:?}") };
    assert_eq!((part.name(), part.proof()), ("work_memory", &DerivedPartProof::FoundByCheck));
    assert!(setting(Confidence::Medium, own()).participants.is_empty());
    assert!(setting(Confidence::High, measured()).participants.is_empty());
    let finding = Finding { confidence: Confidence::High, ..about(SubjectKind::Setting, "work_memory") };
    let slowed = of_finding(
        &finding,
        &finding.facts,
        RowsOfFinding::of_one(Some(counted("41")), Some(own())),
        &hour(),
        ANYBODY,
        &[],
    )
    .unwrap();
    assert_eq!(slowed.status, Status::PartConfirmed, "also if it says which statement had the trouble");
    assert!(matches!(only(&slowed), (_, Statement::Suffered { .. })));
}

#[test]
fn a_statement_without_its_text_is_still_named_by_its_hash_and_its_queries() {
    let case = judged(&insert(|_| {}), None);
    assert_eq!((case.status, case.first_whole_sql()), (Status::StatementConfirmed, None));
    let (_, known) = only(&case);
    assert!(!known.statement().sql.is_available());
    assert!(matches!(&known.statement().history, Some(DerivedHistoryMatch::Recorded { family, .. })
        if family.members.len() == 2 && family.id.label() == "0A"));
    // Without any row that measured it, nothing can be shown as evidence.
    let finding = insert(|_| {});
    let unlinked = of_finding(
        &finding,
        &finding.facts,
        RowsOfFinding::of_one(Some(definition("41")), None),
        &hour(),
        ANYBODY,
        &[],
    )
    .unwrap();
    assert!(unlinked.participants.is_empty() && unlinked.impact.shares.len() == 1);
}

/// A log of finished queries has the text in the row with the numbers. A row of counters has none, so nothing takes one
/// from it.
#[test]
fn a_statement_can_have_its_text_in_the_row_that_measured_it() {
    let finding = insert(|_| {});
    let text = counted("41");
    let row = text.reference.clone();
    let rows = RowsOfFinding::of_one(Some(text), Some(row.clone()));
    let logged = of_finding(&finding, &finding.facts, rows, &hour(), ANYBODY, &[]).unwrap();
    assert_eq!(logged.first_whole_sql(), Some(INSERT));
    let (_, known) = only(&logged);
    let Some(DerivedHistoryMatch::Recorded { evidence, .. }) = &known.statement().history else { panic!("{known:?}") };
    assert_eq!(evidence.as_slice(), [row]);
    let saved = serde_json::to_string(&logged).unwrap();
    assert_eq!(serde_json::from_str::<DerivedCase>(&saved).unwrap(), logged);
    let says_it = r#","has_its_text":true"#;
    assert_eq!(saved.matches(says_it).count(), 1);
    assert!(serde_json::from_str::<DerivedCase>(&saved.replace(says_it, "")).is_err(), "nothing defines the text");
}

#[test]
fn equal_run_counts_are_told_as_a_guess() {
    let half = work(42_092.0, 1_368_334.5, &[]);
    let finding = share_of(
        ScanFixture::healthy()
            .query("41", INSERT, |_| {})
            .query("42", INSERT, |_| {})
            .recorded_statement("0A", &[("41", half.clone()), ("42", half)])
            .equal_calls("41", 3, 42_092.0),
    );
    let case = judged(&finding, Some(definition("41")));
    let [claim] = case.claims.as_slice() else { panic!("{:?}", case.claims) };
    assert_eq!(claim.kind, DerivedClaimKind::Hypothesis);
    assert!(claim.text.contains("query 41") && claim.text.contains("each of the 3 hours"), "{}", &*claim.text);
}

#[test]
fn the_score_of_a_finding_keeps_to_the_scale_of_all_answers() {
    let score = |score: f64| {
        let mut finding = about(SubjectKind::Table, "app.orders");
        finding.impact.score = score;
        judged(&finding, None).impact.score
    };
    assert_eq!([score(-1.0), score(0.0), score(41.5), score(100.0), score(140.0)], [0.0, 0.0, 41.5, 100.0, 100.0]);
    assert_eq!(score(f64::NAN), 0.0);
}

/// The incident that this kind of work opened in the hour of the finding.
fn incident_about(measure: HeavyMeasure, finding: &Finding) -> JudgedExplanation {
    let recorded = finding.facts.recorded_statement.as_deref().unwrap().clone();
    let work = HeavyWork {
        measure,
        own: 1_368,
        whole: 2_485,
        extent: WorkExtent::Exact,
        highest_before: 0,
        hours_read: 24,
        last: None,
        is_unusual: true,
    };
    let opened = HeavyStatement {
        statement: recorded.statement.id.clone(),
        text_rules: TEXT_RULES,
        hour: UtcInstant::parse("2026-11-13T10:00:00Z").unwrap(),
        so_far: None,
        queries: vec![definition("41").identity],
        work: vec![work],
    };
    let said = IncidentExplanation::default();
    let mut incident = CaseExplanation::default();
    incident
        .add(of_recorded_work(said, &opened, recorded, Some(definition("41")), measured(), ANYBODY, &[]).unwrap())
        .unwrap();
    incident.judge(ANYBODY)
}

fn incident_of(finding: &Finding) -> JudgedExplanation {
    incident_about(HeavyMeasure::Elapsed, finding)
}

/// The history counts the runs that failed and doesn't say why. The largest part of the hour's work doesn't say it either.
#[test]
fn an_incident_about_failed_runs_shows_the_statement_and_never_blames_it() {
    let finding = insert(|_| {});
    let judged = incident_about(HeavyMeasure::FailedRuns, &finding);
    assert_eq!(judged.verdict.status, Status::Unestablished);
    let [one] = judged.explanation.participants.entries.as_slice() else { panic!("one statement") };
    assert_eq!(one.all_roles(), [Role::Affected].into());
    assert!(matches!(one.statements.as_slice(), [Statement::Suffered { statement }] if statement.sql.is_available()));
    assert_eq!(incident_of(&finding).verdict.status, Status::StatementConfirmed, "its time is its own work");
}

#[test]
fn an_incident_and_the_finding_of_its_hour_say_the_same_about_the_statement() {
    let did_it = (insert(|_| {}), Role::Contributor, Status::StatementConfirmed, 2_736_669.0 / 4_970_067.0);
    // Nearly all waits for locks, but only 38 seconds in an hour.
    let waited = (held_up(WaitClass::Lock, 38_518.0, 40_000.0), Role::Affected, Status::Unestablished, 38.518 / 300.0);
    for (finding, role, status, weight) in [did_it, waited] {
        let (case, incident) = (judged(&finding, Some(definition("41"))), incident_of(&finding));
        assert_eq!(incident.explanation.participants, case.participants);
        assert_eq!(only(&case).0, [role]);
        assert_eq!((incident.verdict.status, case.status), (status, status));
        let impact = incident.verdict.impact;
        assert!(!impact.shares.is_empty());
        assert_eq!(impact.shares, case.impact.shares);
        assert_eq!(impact.score.round(), share_score(weight).round());
    }
}

/// The day's part of its work, which is what somebody asks for who wants to know what costs most here.
#[test]
fn an_answer_has_the_shares_of_the_hour_and_of_the_day() {
    let mut finding = insert(|_| {});
    let recorded = finding.facts.recorded_statement.as_mut().unwrap();
    let day = RecordedShare {
        own: 2_736_669.0,
        whole: 4_970_067.0,
        calls: Some(84_184.0),
        periods: 7,
        expected_periods: 24,
        from: "2026-11-12T11:00:00Z".into(),
        ..recorded.shares[0].clone()
    };
    recorded.over_day = vec![day.clone()];
    let (case, incident) = (judged(&finding, Some(definition("41"))), incident_of(&finding));
    for impact in [&case.impact, &incident.verdict.impact] {
        assert_eq!((impact.shares.len(), &impact.over_day), (1, &vec![day.clone()]));
        let said = said(&words::impact(impact));
        assert!(said.contains("55% of all recorded run time") && said.contains("7 of the 24"), "{said}");
    }
    // In no single hour it had to do most of the work.
    finding.facts.recorded_statement.as_mut().unwrap().shares.clear();
    let impact = incident_of(&finding).verdict.impact;
    assert_eq!((impact.shares.len(), impact.score), (0, share_score(day.ratio())));
}

#[test]
fn an_incident_keeps_its_shares_until_another_hour_is_measured() {
    let first = incident_of(&insert(|_| {}));
    let after = |answer: JudgedExplanation| {
        CaseExplanation::after(answer.explanation, answer.verdict.impact, Originals::SomeAreGone).unwrap()
    };
    let unread = after(first.clone()).judge(ANYBODY);
    assert_eq!(unread.verdict.impact, first.verdict.impact);
    let newer = incident_of(&held_up(WaitClass::Lock, 38_518.0, 40_000.0)).verdict.impact.shares;
    let mut next = after(unread);
    next.add(IncidentExplanation { shares: newer.clone(), ..IncidentExplanation::default() }).unwrap();
    let impact = next.judge(ANYBODY).verdict.impact;
    assert_ne!(newer, first.verdict.impact.shares);
    assert_eq!(impact.shares, newer);
    // An answer that had measured nothing says nothing about how bad it was.
    let mut unmeasured = after(CaseExplanation::default().judge(ANYBODY));
    let small: Vec<_> = newer.into_iter().map(|share| RecordedShare { own: share.whole / 100.0, ..share }).collect();
    unmeasured.add(IncidentExplanation { shares: small, ..IncidentExplanation::default() }).unwrap();
    assert_eq!(unmeasured.judge(ANYBODY).verdict.impact.score.round(), 4.0);
}

/// Half of all work is a lot in a busy hour. In an hour in which hardly anything ran, it comes after a chain of sessions
/// that waited for a minute.
#[test]
fn most_of_the_work_of_an_idle_hour_is_little() {
    let half_of = |all_ms: f64| {
        let half = work(100.0, all_ms / 2.0, &[]);
        let scan = ScanFixture::healthy().query("41", INSERT, |_| {}).recorded_statement("0A", &[("41", half.clone())]);
        let mut finding = share_of(scan.recorded_elsewhere(&half));
        finding.impact.score = share_score(0.5);
        let scores = [judged(&finding, Some(definition("41"))).impact, incident_of(&finding).verdict.impact];
        scores.map(|impact| impact.score.round())
    };
    assert_eq!(half_of(18_000.0), [17.0, 17.0]);
    assert_eq!(half_of(300_000.0), [71.0, 71.0]);
    assert_eq!(half_of(9_000_000.0), [71.0, 71.0]);
}
