use super::*;
use crate::work_share::WorkShareDiagnosis;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    CheckId, FindingId, Severity,
    finding::{Actionability, Category, Confidence, FindingFacts, Subject},
    workload::family::RecordedWork,
};

fn finding(check: &str, key: &str, kind: SubjectKind, name: &str, refs: &[CatalogObjectRef]) -> Finding {
    let check = CheckId::parse(check).unwrap();
    Finding {
        id: FindingId::new(&check, key).unwrap(),
        check,
        category: Category::Queries,
        severity: Severity::Low,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: "A title".into(),
        summary: "A summary".into(),
        subject: Subject { kind, name: name.into() },
        impact: Default::default(),
        metrics: vec![],
        queries: vec![],
        fix: None,
        verify: vec![],
        verification_basis: Default::default(),
        caveats: vec![],
        last_seen: None,
        inactive: false,
        facts: FindingFacts { catalog_refs: refs.to_vec(), ..Default::default() },
    }
}

fn at(database: &str) -> Places<'_> {
    Places { own: database, server: None }
}

fn statement(text: &str) -> StatementId {
    StatementId::HashAndText { hash: "0x11".into(), schema: None, text_digest: text.into() }
}

fn native(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn about_query(
    check: &str,
    key: &str,
    id: &str,
    statement: Option<&StatementId>,
    native: Option<&NativeQueryIdentity>,
) -> CauseIdentity {
    let finding = finding(check, key, SubjectKind::Query, id, &[]);
    identify(at("shop"), &finding, |asked| (asked == id).then_some(QueryNames { statement, native })).unwrap()
}

#[test]
fn a_statement_keeps_its_identity_when_its_query_gets_another_id() {
    let orders = statement("orders");
    let first = about_query("regression", "8", "8", Some(&orders), Some(&native("8")));
    assert_eq!(first, about_query("regression", "88", "88", Some(&orders), Some(&native("88"))));

    let another = about_query("regression", "8", "8", Some(&statement("customers")), Some(&native("8")));
    assert_ne!(first.subject, another.subject, "two texts can have the same hash");

    let slow = about_query("heavy-query", "8", "8", Some(&orders), Some(&native("8")));
    assert_eq!(first.subject, slow.subject, "both are about one statement");
    assert_ne!(first.id, slow.id, "but it has two troubles");
}

#[test]
fn a_statement_can_have_several_troubles_of_one_kind() {
    let orders = statement("orders");
    let of = |key: &str, id: &str| about_query("plan-insights", key, id, Some(&orders), None);
    assert_eq!(of("nested-loops:query-263", "263"), of("nested-loops:query-7", "7"));
    assert_ne!(of("nested-loops:query-263", "263").id, of("sort:query-263", "263").id);
    assert_eq!(replace_whole("8:node-88:step-8", "8", "x"), "x:node-88:step-x");
    assert_eq!(replace_whole("-96:-967", "-96", "x"), "x:-967");
}

/// In one hour it stands out by its run time, and in the next by its waits for locks. Somebody who reads both hours has
/// one case, and not one for each check.
#[test]
fn how_much_of_the_recorded_work_a_statement_did_is_one_trouble_for_every_check() {
    let work = RecordedWork { calls: 1_014.0, elapsed_ms: Some(900_000.0), ..RecordedWork::nothing() };
    let scan = ScanFixture::healthy()
        .query("8", "UPDATE app.orders SET state = 1 WHERE id = 7", |_| {})
        .recorded_statement("0A", &[("8", work)]);
    let [share] = &findings(&scan.admit(), &WorkShareDiagnosis)[..] else { panic!("one statement did all the work") };
    let statement = share.facts.recorded_statement.as_ref().unwrap().statement.id.clone();
    let of = |finding: &Finding| {
        let names = QueryNames { statement: Some(&statement), native: None };
        identify(at("shop"), finding, |_| Some(names)).unwrap()
    };
    let heavy = Finding { facts: share.facts.clone(), ..finding("heavy-query", "8", SubjectKind::Query, "8", &[]) };
    assert_eq!(of(share), of(&heavy));

    // That it runs too often is another trouble, with another remedy.
    let chatty = of(&finding("chatty-query", "8", SubjectKind::Query, "8", &[]));
    assert_eq!(chatty.subject, of(share).subject);
    assert_ne!(chatty.id, of(share).id);
}

#[test]
fn a_query_without_a_known_statement_goes_by_the_id_of_its_source() {
    let of = |native: Option<&NativeQueryIdentity>| about_query("heavy-query", "8", "8", None, native);
    assert_eq!(of(Some(&native("a92b"))), of(Some(&native("a92b"))));
    assert_ne!(of(Some(&native("a92b"))).id, of(Some(&native("b310"))).id);
    assert_ne!(of(None).id, about_query("heavy-query", "9", "9", None, None).id);
}

#[test]
fn a_table_and_its_index_are_two_subjects_and_a_table_is_the_same_for_each_check() {
    let table = CatalogObjectRef::Table { schema: "dbo".into(), table: "orders".into() };
    let index = CatalogObjectRef::Index { schema: "dbo".into(), table: "orders".into(), index: "ix_status".into() };
    let of = |check: &str, kind, refs: &[CatalogObjectRef]| {
        let found = finding(check, "dbo.orders", kind, "dbo.orders", refs);
        identify(at("shop"), &found, |_| unreachable!("it isn't about a query")).unwrap()
    };
    let scanned = of("scan-heavy", SubjectKind::Table, &[index.clone(), table.clone()]);
    assert_eq!(scanned.subject, of("missing-index", SubjectKind::Table, std::slice::from_ref(&table)).subject);
    let duplicate = of("duplicate-index", SubjectKind::Index, &[table, index.clone()]);
    assert_ne!(scanned.subject, duplicate.subject);
    assert_eq!(duplicate.subject, of("last-page-insert", SubjectKind::Index, &[index]).subject);
}

#[test]
fn a_part_of_the_database_is_known_by_the_name_that_its_check_gives_it() {
    let of = |scope: &str, key: &str, kind| {
        identify(at(scope), &finding("tier-limit", key, kind, "shop", &[]), |_| None).unwrap()
    };
    let cpu = of("shop", "cpu", SubjectKind::Database);
    let log = of("shop", "log-write", SubjectKind::Database);
    assert_eq!(cpu.subject, log.subject);
    assert_ne!(cpu.id, log.id);
    assert_ne!(cpu, of("archive", "cpu", SubjectKind::Database), "two databases can have the same trouble");
    // Nobody could read which table it is, so only the name in the ID tells it apart.
    assert_ne!(of("shop", "a", SubjectKind::Table).id, of("shop", "b", SubjectKind::Table).id);
}

#[test]
fn words_and_severity_change_nothing() {
    let mut found = finding("tier-limit", "cpu", SubjectKind::Database, "shop", &[]);
    let before = identify(at("shop"), &found, |_| None).unwrap();
    (found.severity, found.title, found.summary) = (Severity::High, "Ein Titel".into(), "Ein Text".into());
    assert_eq!(identify(at("shop"), &found, |_| None).unwrap(), before);
}

#[test]
fn a_statement_that_only_samples_name_is_the_subject() {
    use culprit_model::workload::{
        sampled::{SampledHour, SampledTime},
        share::{EarlierHours, HourCompared},
    };
    let statement = StatementId::HashOnly { hash: "42".into(), schema: None };
    let time = SampledTime { estimated_ms: 1.0, samples: 1 };
    let mut found = finding("sampled-share", "42", SubjectKind::Query, "42", &[]);
    found.facts.sampled_hour = Some(Box::new(SampledHour {
        statement: statement.clone(),
        from: culprit_model::UtcInstant::parse("2026-10-01T12:00:00Z").unwrap(),
        watched_seconds: 3_600,
        own: time,
        whole: time,
        earlier: EarlierHours {
            compared: HourCompared::Unusual,
            hours: 24,
            read: 24,
            in_incident: 0,
            so_far: None,
            highest: 0.0,
            last: None,
        },
    }));
    let identity = identify(at("shop"), &found, |_| None).unwrap();
    let expected = SubjectId::of("shop", &CauseSubject::Statement { id: statement }).unwrap();
    assert_eq!(identity.subject, expected);
}

#[test]
fn what_a_server_shares_is_one_subject_for_all_its_databases() {
    let of = |own: &str, server: Option<&str>, of_the_server: bool| {
        let mut found = finding("repeated-wait", "2:1:122", SubjectKind::Database, "", &[]);
        let thing = CauseSubject::Shared { resource: "2:1:122".into() };
        found.facts.outlook = Some(Outlook::SameThingAgain { thing, of_the_server, hours: 3, of: 24, at_once: 5 });
        identify(Places { own, server }, &found, |_| unreachable!("it isn't about a query")).unwrap()
    };
    assert_eq!(of("shop", Some("server"), true), of("stock", Some("server"), true));
    assert_ne!(of("shop", Some("server"), false), of("stock", Some("server"), false), "each database has its own");
    assert_ne!(of("shop", None, true), of("stock", None, true), "nobody knows that it's one server");
}
