use super::{super::tests::*, *};
use culprit_model::{
    NativeIdentity, NativeQueryIdentity, WaitClass,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{FamilyBasis, FamilyMember, RecordedPeriod, StatementFamily, StatementId, WorkExtent},
        share::OmittedStatements,
    },
};

fn work(elapsed_ms: f64, lock_ms: f64) -> RecordedWork {
    let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), rows: None, ..RecordedTotals::nothing() };
    RecordedWork { calls: 10.0, elapsed_ms: Some(elapsed_ms), totals, ..RecordedWork::nothing() }
}

fn period(from: &str, until: &str, work: RecordedWork) -> RecordedPeriod {
    RecordedPeriod {
        intervals: 1,
        interval: TelemetryInterval { native_id: "71".into(), from: from.into(), until: until.into() },
        work,
    }
}

fn id() -> StatementId {
    hash_only()
}

pub(in crate::ledger) fn ranked(from: &str, until: &str, omitted: Option<OmittedStatements>) -> RankedStatements {
    let member = |id: &str, work| FamilyMember {
        query: NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() },
        object: None,
        plans: vec![],
        periods: vec![period(from, until, work)],
    };
    let statement = StatementFamily {
        id: id(),
        basis: FamilyBasis::QueryHashOnly,
        text_digest: None,
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![member("1", work(300.0, 0.0)), member("2", work(200.0, 0.0))],
        omitted: None,
    };
    RankedStatements {
        whole: vec![period(from, until, work(900.0, 40.0))],
        statements: vec![statement],
        omitted,
        compared: vec![],
        call_patterns: vec![],
        followed: vec![],
    }
}

/// Its queries have the same text.
pub(in crate::ledger) fn prove(statement: &mut StatementFamily) -> StatementId {
    let text = "0".repeat(64);
    statement.id = StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: text.clone() };
    (statement.basis, statement.text_digest) = (FamilyBasis::VerifiedDefinition, Some(text));
    statement.id.clone()
}

pub(in crate::ledger) fn page(ranked: &RankedStatements) -> Option<HourPage> {
    let read = ReadInterval {
        scope: "database-1".into(),
        source: "history".into(),
        read_at: UtcInstant::parse("2030-05-06T05:01:00Z").unwrap(),
        input: Digest::sha256(b"read"),
    };
    page_of(read, ranked).unwrap()
}

pub(in crate::ledger) const FROM: &str = "2030-05-06T04:00:00Z";
pub(in crate::ledger) const UNTIL: &str = "2030-05-06T05:00:00Z";

#[test]
fn a_closed_hour_has_the_work_of_each_statement_and_of_the_database() {
    let page = page(&ranked(FROM, UNTIL, None)).unwrap();
    assert!(page.is_valid() && page.is_whole());
    assert_eq!(page.text_rules, Some(TEXT_RULES));
    assert_eq!(page.hour, UtcHour::containing(&UtcInstant::parse(FROM).unwrap()));
    let of = |subject, measure| {
        let key = LedgerKey { subject, by: None, measure: LedgerMeasure::Work(measure) };
        page.entries.get(&key).copied()
    };
    let statement = || CauseSubject::Statement { id: id() };
    assert_eq!(of(statement(), WorkMeasure::Elapsed), Some(sum(500.0)));
    assert_eq!(of(statement(), WorkMeasure::Calls), Some(sum(20.0)));
    assert_eq!(of(CauseSubject::Database, WorkMeasure::Elapsed), Some(sum(900.0)));
    assert_eq!(of(CauseSubject::Database, WorkMeasure::Wait { class: WaitClass::Lock }), Some(sum(40.0)));
    // It waited for no lock, which needs no entry because nothing was left out.
    assert_eq!(of(statement(), WorkMeasure::Wait { class: WaitClass::Lock }), None);
    assert!(page.measured.contains(&LOCKS));
    assert!(!page.measured.contains(&LedgerMeasure::Work(WorkMeasure::Rows)), "nobody counted them");
}

#[test]
fn what_the_ranking_left_out_is_an_upper_limit_for_every_other_statement() {
    let rest = OmittedStatements {
        statements: 7,
        work: RecordedWork { extent: WorkExtent::AtLeast, ..work(9.0, 4.0) },
        unidentified: RecordedWork { elapsed_ms: None, ..work(0.0, 1.0) },
        same_hash: vec![],
    };
    let page = page(&ranked(FROM, UNTIL, Some(rest))).unwrap();
    assert!(page.is_valid());
    let left = page.left_out[&LOCKS];
    assert_eq!((left.subjects, left.value, left.unidentified), (7, sum_at_least(4.0), 1.0));
    let time = page.left_out[&LedgerMeasure::Work(WorkMeasure::Elapsed)];
    assert_eq!(time.unidentified, 9.0, "nobody knows how much of it, so it can be all");
    let key = LedgerKey { subject: CauseSubject::Statement { id: id() }, by: None, measure: LOCKS };
    assert_eq!(page.entries[&key], sum(0.0), "its zero is known, although others were left out");
}

#[test]
fn a_readable_secondary_has_pages_of_its_own() {
    let identity = NativeIdentity { id: "2".into(), qualifiers: BTreeMap::new() };
    let secondary = CollectedQueryPopulation::Population { identity: identity.clone() };
    let of = |population| scope("database-1", &population).unwrap();
    assert_eq!(of(CollectedQueryPopulation::Unpartitioned).as_deref(), Some("database-1"));
    assert_eq!(of(secondary), Some(format!("database-1/{}", identity.key().unwrap())));
    assert_eq!(of(CollectedQueryPopulation::Unknown), None);
    let belongs = |scope| is_history_of("database-1", scope);
    assert!(belongs("database-1") && belongs("database-1/2f") && !belongs("database-12") && !belongs("database"));
}

#[test]
fn an_interval_belongs_to_one_hour_or_to_none() {
    let covered = |from, until| page(&ranked(from, until, None)).map(|page| page.covered.parts().to_vec());
    assert_eq!(covered("2030-05-06T04:15:00Z", "2030-05-06T04:30:00Z"), Some(vec![(900, 1_800)]));
    assert_eq!(covered("2030-05-06T04:30:00Z", "2030-05-06T05:30:00Z"), None);
    assert_eq!(covered("2030-05-06T00:00:00Z", "2030-05-07T00:00:00Z"), None);
    let mut two = ranked(FROM, UNTIL, None);
    two.whole.push(two.whole[0].clone());
    assert_eq!(page(&two), None);
}

#[test]
fn a_page_says_which_query_ran_as_often_as_the_others() {
    let mut ranked = ranked(FROM, UNTIL, None);
    assert!(page(&ranked).unwrap().matching_calls.is_empty(), "their texts aren't known");
    let id = prove(&mut ranked.statements[0]);
    let page = page(&ranked).unwrap();
    assert!(page.is_valid());
    assert_eq!(page.matching_calls[&id].values().collect::<Vec<_>>(), [&10.0, &10.0]);
}
