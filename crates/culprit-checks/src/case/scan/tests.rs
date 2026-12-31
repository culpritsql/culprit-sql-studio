use super::ScanRows;
use crate::{
    big_result::BigResultDiagnosis,
    blocking::made_up_engine::ANYBODY,
    case::{Role, RowsOfFinding, Status, of_finding, who},
    slow_storage::SlowStorageDiagnosis,
    test_grammar::STATEMENT_GRAMMAR,
    work_share::WorkShareDiagnosis,
};
use culprit_check_kit::test_support::{FixtureScan, ScanFixture, findings, unworded_finding};
use culprit_model::{
    FileKind,
    finding::{Finding, QueryRef, Subject, SubjectKind},
    plan::{DefinitionPayload, PortablePlan},
    resources::{FileIo, FileIoContext, FileScope},
    waits::WaitStat,
    workload::{PlanVariant, QueryCosts, RecordedTotals, family::RecordedWork},
};
use culprit_protocol::{
    EvidenceOrigin, Look, NativeRecordIdentity,
    derived_diagnosis::{
        DerivedCase,
        participants::{
            DerivedParticipantStatement as Statement, DerivedReason, DerivedStatementIdentity, DerivedStatementSupport,
            DerivedWhen,
        },
        responsibility::Responsibility,
    },
};
use std::collections::BTreeMap;

const INSERT: &str = "INSERT INTO app.parts SELECT part_id FROM app.part_tree WHERE kind = 41";

fn about(kind: SubjectKind, name: &str, queries: &[&str]) -> Finding {
    let queries = queries.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    Finding { subject: Subject { kind, name: name.into() }, queries, ..unworded_finding() }
}

fn look(scan: &FixtureScan) -> Look {
    Look::scan(&scan.base().fields().id, &"orders").unwrap()
}

type Rows<'a> = ScanRows<'a, PortablePlan, QueryCosts, PlanVariant, WaitStat>;

fn with_rows<T>(scan: &FixtureScan, read: impl FnOnce(&Rows<'_>) -> T) -> T {
    let base = scan.base().fields();
    read(&ScanRows {
        look: &look(scan),
        taken_at: ScanFixture::TAKEN_AT,
        workload: base.workload.as_ref(),
        settings: &base.settings,
        grammar: &STATEMENT_GRAMMAR,
    })
}

fn evidence(scan: &FixtureScan, finding: &Finding) -> RowsOfFinding {
    with_rows(scan, |rows| rows.evidence(finding, &finding.facts).unwrap())
}

fn judged(scan: &FixtureScan, finding: &Finding) -> DerivedCase {
    let shown = evidence(scan, finding);
    let looked_at = with_rows(scan, |rows| rows.looked_at());
    of_finding(finding, &finding.facts, shown, &looked_at, ANYBODY, &[]).unwrap()
}

#[test]
fn a_finding_of_a_scan_names_its_statement_and_the_row_of_the_scan_that_shows_it() {
    let scan = ScanFixture::healthy().query("40", "SELECT 1", |_| {}).query("41", INSERT, |_| {}).admit();
    let case = judged(&scan, &about(SubjectKind::Query, "41", &["41"]));
    assert!(case.is_valid(), "{case:#?}");
    let shown = case.first_sql().unwrap();
    assert!(shown.starts_with("INSERT INTO app.parts") && !shown.contains("41"), "{shown}");
    let mut rows = 0;
    for receipt in case.participants.evidence() {
        assert_eq!((receipt.origin, receipt.row_ordinal), (EvidenceOrigin::Scan, 1));
        assert_eq!(receipt.capture.observation_id, scan.base().fields().id);
        rows += 1;
    }
    assert!(rows > 0);
    let reasons: Vec<_> = case.confidence.reasons.iter().map(|reason| reason.text()).collect();
    assert_eq!(
        reasons.last().unwrap(),
        &"One scan has only the totals of the whole time that it covers. It can't say when most of it happened."
    );
}

#[test]
fn a_finding_whose_title_names_what_to_change_has_no_answer_that_consists_of_a_limit() {
    let scan = ScanFixture::healthy().query("41", INSERT, |_| {}).admit();
    let finding = about(SubjectKind::Table, "app.parts", &["41"]);
    let shown = evidence(&scan, &finding);
    let looked_at = with_rows(&scan, |rows| rows.looked_at());
    let judged = |rule| of_finding(&finding, &finding.facts, shown.clone(), &looked_at, rule, &[]);
    let case = judged(Responsibility::ItsSubject).unwrap();
    assert!(!case.participants.is_empty(), "the statement that had the trouble stays");
    assert_eq!(case.confidence.reasons, []);
    let said: Vec<_> = judged(ANYBODY).unwrap().confidence.reasons;
    assert!(said.len() > 1, "an answer about somebody has its limit: {said:?}");
}

#[test]
fn a_statement_with_most_of_the_work_is_confirmed_from_a_scan_as_from_the_collector() {
    let work = RecordedWork {
        calls: 1_000.0,
        elapsed_ms: Some(2_000_000.0),
        totals: RecordedTotals::nothing(),
        ..RecordedWork::nothing()
    };
    let half = |id| (id, work.clone());
    // A source can also say which of its queries are one statement and have only running totals.
    for windowed in [true, false] {
        let scan = ScanFixture::healthy()
            .query("41", INSERT, |_| {})
            .query("42", INSERT, |query| query.total_time_ms *= 2.0)
            .recorded_statement("0A", &[half("41"), half("42")])
            .recorded_elsewhere(&RecordedWork { elapsed_ms: Some(1_000_000.0), ..work.clone() })
            .workload(|workload| workload.windowed = windowed)
            .admit();
        let mut found = findings(&scan, &WorkShareDiagnosis);
        let finding = found.remove(0);
        let RowsOfFinding { text, measured, .. } = evidence(&scan, &finding);
        assert_eq!(text.unwrap().identity.query_id, "42", "the one with most of the work");
        assert_eq!(measured.unwrap().row_ordinal, 1);
        let case = judged(&scan, &finding);
        assert_eq!(case.status, Status::StatementConfirmed);
        assert!(!case.impact.shares.is_empty());
    }
}

/// The measured row says who did the work. Whether that's too much stays the decision of the check.
#[test]
fn a_measured_row_confirms_a_finding_and_is_no_reason_for_one() {
    let found = |rows_a_run: f64| {
        let scan = ScanFixture::healthy()
            .query("41", "SELECT part_id FROM app.parts WHERE kind = 41", |query| {
                query.rows = Some(query.executions * rows_a_run);
            })
            .admit();
        assert!(scan.base().fields().workload.as_ref().unwrap().queries[0].executions >= 20.0);
        let mut found = findings(&scan, &BigResultDiagnosis::bind(scan.contributed(BTreeMap::new())));
        found.pop().map(|finding| judged(&scan, &finding))
    };
    let case = found(10_000.0).unwrap();
    assert_eq!(case.status, Status::StatementConfirmed);
    assert!(found(9_999.0).is_none(), "below the limit of its check");
}

#[test]
fn a_statement_whose_counters_have_no_known_beginning_still_has_its_case() {
    let scan = ScanFixture::healthy()
        .query("41", INSERT, |_| {})
        .workload(|workload| (workload.windowed, workload.window_start) = (false, None))
        .admit();
    let case = judged(&scan, &about(SubjectKind::Query, "41", &["41"]));
    assert!(case.is_valid(), "{case:#?}");
    assert_eq!(case.status, Status::CandidatesOnly, "the check named it");
}

#[test]
fn queries_that_are_only_examples_are_not_called_one_statement() {
    let scan = ScanFixture::healthy().query("41", INSERT, |_| {}).query("42", "SELECT 2", |_| {}).admit();
    for queries in [&["41", "42"][..], &["43"], &[]] {
        assert_eq!(evidence(&scan, &about(SubjectKind::Query, "41", queries)), RowsOfFinding::default());
    }
    let without = ScanFixture::healthy().with(|fields| fields.workload = None).admit();
    assert_eq!(evidence(&without, &about(SubjectKind::Query, "41", &["41"])), RowsOfFinding::default());
}

#[test]
fn a_history_defines_a_query_and_running_totals_only_count_it() {
    let identity = |windowed: bool| {
        let scan = ScanFixture::healthy().query("41", INSERT, |_| {}).workload(|work| work.windowed = windowed).admit();
        let case = judged(&scan, &about(SubjectKind::Query, "41", &["41"]));
        let known: Vec<&Statement> = case.participants.entries.iter().flat_map(|entry| &entry.statements).collect();
        known[0].statement().identity.clone().unwrap()
    };
    assert!(matches!(identity(true), DerivedStatementIdentity::QueryHistory(query) if query.query_id == "41"));
    assert!(matches!(identity(false), DerivedStatementIdentity::StatementCounters(query) if query.query_id == "41"));
}

#[test]
fn the_value_of_a_setting_is_shown_by_its_own_row() {
    let scan = ScanFixture::healthy().setting("fsync", "off").setting("limit", "8").admit();
    let RowsOfFinding { text, measured, .. } = evidence(&scan, &about(SubjectKind::Setting, "limit", &["41"]));
    let measured = measured.unwrap();
    assert_eq!((text, measured.row_ordinal), (None, 1));
    assert!(matches!(&measured.native_key, NativeRecordIdentity::Setting { name, .. } if name == "limit"));
    let twice = ScanFixture::healthy().setting("limit", "8").setting("limit", "9").admit();
    assert_eq!(evidence(&twice, &about(SubjectKind::Setting, "limit", &[])), RowsOfFinding::default());
}

#[test]
fn running_totals_go_on_until_the_scan() {
    let window = |start: Option<&str>, end: Option<&str>| {
        let scan = ScanFixture::healthy()
            .workload(|workload| {
                workload.window_start = start.map(Into::into);
                workload.window_end = end.map(Into::into);
            })
            .admit();
        with_rows(&scan, |rows| rows.looked_at())
    };
    let (start, end) = (ScanFixture::WINDOW_START, "2026-10-11T11:00:00Z");
    let measured = |until| DerivedWhen::measured(start, until).unwrap();
    assert_eq!(window(Some(start), Some(end)), measured(end));
    assert_eq!(window(Some(start), None), measured(ScanFixture::TAKEN_AT));
    assert_eq!(window(None, Some(end)), DerivedWhen::look(ScanFixture::TAKEN_AT));
}

/// Slow storage with two statements that read much from it. Its counters began with those of the statements.
fn slow_storage(reads: Option<[f64; 2]>) -> FixtureScan {
    let files = FileIo {
        name: "data".into(),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        database: None,
        reads: 4_000.0,
        read_ms: Some(120_000.0),
        read_bytes: None,
        writes: 0.0,
        write_ms: None,
        write_bytes: None,
        scope: Some(FileScope::Database),
        stats_reset: Some(ScanFixture::WINDOW_START.into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: None,
    };
    ScanFixture::healthy()
        .pressure(|pressure| pressure.files = vec![files])
        .query("41", INSERT, |query| query.physical_reads = reads.map(|[first, _]| first))
        .query("42", "SELECT 1", |query| query.physical_reads = reads.map(|[_, second]| second))
        .admit()
}

fn storage_case(scan: &FixtureScan) -> DerivedCase {
    let finding = findings(scan, &SlowStorageDiagnosis).remove(0);
    let looked_at = with_rows(scan, |rows| rows.looked_at());
    of_finding(&finding, &finding.facts, evidence(scan, &finding), &looked_at, who::STORAGE, &[]).unwrap()
}

#[test]
fn slow_storage_names_who_needed_the_most_of_it_and_says_that_the_cause_is_open() {
    let scan = slow_storage(Some([20_000.0, 30_000.0]));
    let case = storage_case(&scan);
    assert!(case.is_valid(), "{case:#?}");
    assert_eq!(case.status, Status::CandidatesOnly);
    let entries = &case.participants.entries;
    assert!(entries.iter().all(|entry| entry.all_roles().into_iter().eq([Role::Contributor])));
    let shown: Vec<_> = entries.iter().map(|entry| (&entry.statements[..], entry.evidence[0].row_ordinal)).collect();
    let own = |known: &Statement| match known {
        Statement::Supported { support, .. } => match &support[..] {
            [DerivedReason { why: DerivedStatementSupport::UsedStorage { used }, relations }] => {
                assert_eq!(relations[0].when, with_rows(&scan, |rows| rows.looked_at()), "the time of its numbers");
                (used.own, used.listed)
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    let [([second], 1), ([first], 0)] = shown[..] else { panic!("{shown:#?}") };
    assert_eq!((own(second), own(first)), ((30_000.0, 50_000.0), (20_000.0, 50_000.0)));
    let DefinitionPayload::Available { text, .. } = &first.statement().sql else { panic!("its text") };
    assert!(text.starts_with("INSERT INTO app.parts"), "{text}");
    let reasons: Vec<_> = case.confidence.reasons.iter().map(|reason| reason.text()).collect();
    assert_eq!(
        reasons,
        [
            "Statements that may be responsible are known. None of them is confirmed.",
            "The server measures how slowly its storage answers. Whether the statements ask for too much or the storage \
             gives too little isn't confirmed.",
            "One scan has only the totals of the whole time that it covers. It can't say when most of it happened.",
        ]
    );
}

#[test]
fn slow_storage_with_nobody_to_name_still_says_what_is_open() {
    let case = storage_case(&slow_storage(None));
    assert!(case.participants.is_empty());
    assert_eq!(case.status, Status::Unestablished);
    let last = case.confidence.reasons.last().unwrap();
    assert!(last.text().starts_with("The server measures how slowly its storage answers."), "{last:?}");
}
