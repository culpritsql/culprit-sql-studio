use super::{
    test_support::{Answered, CUSTOMER_VALUE, Decisions, PlayedRow, Promises},
    *,
};
use crate::{
    DefinitionContentKind, DefinitionFields,
    redact::FactShareDisposition,
    saved_scan::{SavedCapture, ScanParts, ScanRead},
};
use culprit_model::{
    CaptureIdentity, ErrorCode, MeasurementScope, Result, Source, SourceState, StateSourceCoverage, catalog_key,
    coverage::{SourcePart, WhyPartial},
    error::SourceRefusal,
    plan::{DefinitionPayload, PayloadUnavailable},
    redact::HiddenValues,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, convert::Infallible};

/// A row whose read makes one mistake. `MISTAKE` says which.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Rule<const MISTAKE: u8> {
    name: String,
    text: DefinitionPayload,
}

const NONE: u8 = 0;
const MASKS_NOTHING: u8 = 1;
const FORGETS_THE_TEXT: u8 = 2;
const SAME_KEY: u8 = 3;
const NEVER_VALID: u8 = 4;
const OTHER_PLACE: u8 = 5;

impl<const MISTAKE: u8> ReadRow for Rule<MISTAKE> {
    const TEXTS: Texts<Self> = if MISTAKE == FORGETS_THE_TEXT {
        Texts::None
    } else {
        Texts::Masked(&[MaskedText {
            kind: DefinitionContentKind::Expression,
            at: if MISTAKE == OTHER_PLACE { "name" } else { "text" },
            text: |rule| Some(&rule.text),
            mask: |rule, grammar| rule.text.redact_for_grammar(grammar),
        }])
    };
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        Ok(if MISTAKE == SAME_KEY { "rule".into() } else { self.name.clone() })
    }

    fn is_valid(&self) -> bool {
        MISTAKE != NEVER_VALID && !self.name.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum Fact<const MISTAKE: u8> {
    OfAScan,
    Rule(Box<Rule<MISTAKE>>),
}

impl CheckedRow for Rule<NONE> {
    const SOURCE: &'static Source = &source_of("rules");

    fn subject_key(&self) -> String {
        format!("rule {}", self.name)
    }
}

impl CheckedRow for Rule<MASKS_NOTHING> {
    const SOURCE: &'static Source = &source_of("other rules");

    fn subject_key(&self) -> String {
        self.name.clone()
    }
}

const fn source_of(name: &'static str) -> Source {
    Source { name, reads: catalog_key!("engine.query_log.source.reads"), delivers: &[], needs: &[] }
}

struct Rules;
impl Rules {
    const SOURCES: &'static [&'static str] = &["rules"];
}

crate::rows_of_reads! { impl[const MISTAKE: u8] Fact<MISTAKE> { Rule of Rules } }

fn rule<const MISTAKE: u8>(name: &str) -> Fact<MISTAKE> {
    Fact::Rule(Box::new(Rule { name: name.into(), text: masked() }))
}

fn masked() -> DefinitionPayload {
    DefinitionPayload::from_redacted_text("tenant = '…'".into())
}

fn recorded(fact: &impl RowsOfReads) -> DefinitionFields<'_, 'static> {
    let mut fields = DefinitionFields::new("");
    fact.read_row().unwrap().record_texts(&mut fields);
    fields
}

/// What the test of every engine says about a read with this mistake.
fn played<const MISTAKE: u8>() -> Vec<String> {
    let (mut promises, row) = (Promises::default(), rule::<MISTAKE>("visible"));
    promises.keeps(
        "a server",
        "visible",
        &row,
        recorded(&row),
        // A row masks with the grammar of its engine, and no engine is here.
        |fact| {
            let Fact::Rule(rule) = fact else { unreachable!() };
            assert!(serde_json::to_string(&rule.text).unwrap().contains(CUSTOMER_VALUE), "it gets a text to mask");
            if MISTAKE != MASKS_NOTHING {
                rule.text = masked();
            }
        },
    );
    promises.finish("rules")
}

#[test]
fn the_test_of_every_engine_finds_each_mistake_in_a_read_without_tests_of_its_own() {
    assert_eq!(played::<NONE>(), [""; 0]);
    for (found, says) in [
        (played::<MASKS_NOTHING>(), "a masked row still shows a customer's value"),
        (played::<FORGETS_THE_TEXT>(), "its read declares none there"),
        (played::<SAME_KEY>(), "the row says that its key is"),
        (played::<NEVER_VALID>(), "its own row is invalid"),
        (played::<OTHER_PLACE>(), "its read declares none there"),
    ] {
        assert!(found.iter().any(|found| found.contains(says)), "{says}: {found:?}");
    }
}

/// What the test of every engine says about a capture of these rows, once `change` has made its mistake.
fn captured(names: &[&str], change: impl Fn(&mut PlayedRow<'_, Fact<NONE>>)) -> Vec<String> {
    let facts: Vec<_> = names.iter().map(|name| rule::<NONE>(name)).collect();
    let played = facts.iter().zip(names).map(|(record, name)| {
        let key = (*name).to_owned();
        let mut row = PlayedRow { key, record, is_valid: true, is_kept: true, exported: Some(record.clone()) };
        change(&mut row);
        row
    });
    let mut promises = Promises::default();
    promises.capture("a file", Ok(&played.collect::<Vec<_>>()), 100);
    promises.finish("rules")
}

#[test]
fn the_test_of_every_engine_finds_each_mistake_in_a_whole_capture() {
    let two = &["one", "another"][..];
    assert_eq!(captured(two, |_| {}), [""; 0]);
    let named_after_a_value = |row: &mut PlayedRow<'_, Fact<NONE>>| row.exported = Some(rule(CUSTOMER_VALUE));
    for (found, says) in [
        (captured(&["one", "one"], |_| {}), "two rows have the key \"one\""),
        (captured(&["one"], |_| {}), "has to show how two rows differ, and has 1"),
        (captured(two, named_after_a_value), "an exported row shows a customer's value"),
        (captured(two, |row| row.exported = None), "its row can't be exported"),
        (captured(two, |row| row.is_valid = false), "its own row is invalid"),
        (captured(two, |row| row.is_kept = false), "the archive refuses its own row"),
    ] {
        assert!(found.iter().any(|found| found.contains(says)), "{says}: {found:?}");
    }
}

/// A file has one size, so its example can't have two.
#[test]
fn an_example_needs_a_second_row_only_where_there_can_be_one() {
    let found = |rows: &[PlayedRow<'_, Fact<NONE>>], most| {
        let mut promises = Promises::default();
        promises.capture("a file", Ok(rows), most);
        promises.finish("rules").len()
    };
    let record = rule("one");
    let only =
        PlayedRow { key: "one".into(), record: &record, is_valid: true, is_kept: true, exported: Some(record.clone()) };
    assert_eq!((found(&[], 1), found(&[only], 1), found(&[], 100)), (1, 0, 1));
}

#[test]
fn an_example_that_nobody_can_read_and_a_row_that_changes_in_the_archive_are_mistakes() {
    /// It forgets on the way back what it was.
    #[derive(Serialize, Deserialize)]
    struct Forgets {
        #[serde(skip_deserializing)]
        name: String,
    }
    let record = Forgets { name: "one".into() };
    let row = PlayedRow { key: "one".into(), record: &record, is_valid: true, is_kept: true, exported: None };
    let mut promises = Promises::default();
    promises.capture("a file", Ok(&[row]), 1);
    promises.capture::<Forgets>("a file", Err(&crate::CollectionStop::InvalidPage.error()), 1);
    let found = promises.finish("rules");
    for says in ["comes back as another one", "its example can't be read"] {
        assert!(found.iter().any(|found| found.contains(says)), "{says}: {found:?}");
    }
}

#[test]
fn a_read_declares_what_it_sends_and_sends_what_it_declares() {
    let found = |declared: &[&str], sent: &[&str]| {
        let mut promises = Promises::default();
        promises.statements("rules", &declared.iter().collect(), &sent.iter().collect());
        promises.finish("rules")
    };
    assert_eq!(found(&["a", "b"], &["b", "a"]), [""; 0]);
    assert_eq!(found(&["a"], &["a", "b"]), ["rules sends a statement that it doesn't declare: \"b\""]);
    assert_eq!(found(&["a", "b"], &["a"]), ["rules declares a statement that it never sends: \"b\""]);
}

#[test]
fn a_recording_without_the_text_that_a_read_masks_proves_nothing() {
    let Fact::Rule(mut row) = rule::<NONE>("visible") else { unreachable!() };
    row.text = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let mut promises = Promises::default();
    let fact = Fact::Rule(row);
    promises.keeps("a server", "visible", &fact, recorded(&fact), |_| {});
    assert_eq!(promises.finish("rules"), ["rules masks text, and no recording has a text there"]);
}

#[test]
fn only_a_row_of_the_table_is_read_from_its_source_and_under_its_key() {
    let row = rule::<NONE>("visible");
    assert!(row.is_read_from("rules") && !row.is_read_from("other") && !Fact::<NONE>::OfAScan.is_read_from("rules"));
    assert!(row.is_read_as("visible") && !row.is_read_as("other") && !Fact::<NONE>::OfAScan.is_read_as("visible"));
    assert!(!rule::<NEVER_VALID>("visible").is_read_from("rules"));
}

const fn listed(id: &'static str, purpose: RecipePurpose, sources: &'static [&'static str]) -> ListedRead {
    ListedRead { id, purpose, on_standby: OnStandby::Answers, subjects: &[RecipeSubject::Database], sources }
}

const READS: [ListedRead; 3] = [
    listed("rules", RecipePurpose::Baseline, &["rules", "waits"]),
    listed("one-rule", RecipePurpose::Investigation, &["rules"]),
    listed("locks", RecipePurpose::Investigation, &["locks", "rules"]),
];

#[test]
fn the_lists_that_nobody_writes_by_hand_come_from_the_table() {
    const ASKED: [&str; count_when_asked(&READS)] = when_asked(&READS);
    assert_eq!(ASKED, ["one-rule", "locks"]);
    const WAITS: Source = Source { name: "waits", ..Source::QUERY_LOG };
    const ARCHIVE: ArchiveSources = ArchiveSources { scan: &[WAITS], independent: &[], additional: &[] };
    const OUTSIDE: [&str; count_outside_archive(&READS, &ARCHIVE)] = outside_archive(&READS, &ARCHIVE);
    assert_eq!(OUTSIDE.as_slice(), ["rules", "locks"], "each source once, whichever reads share it");
}

#[test]
fn a_read_can_only_repeat_as_its_purpose_and_its_dataset_allow() {
    use RecipePurpose::{Baseline, Investigation};
    let fits = |repeats: Repeats, purpose, own| std::panic::catch_unwind(|| repeats.assert_fits(purpose, own)).is_ok();
    for (repeats, purpose, own, expected) in [
        (Repeats::EverySeconds(300), Baseline, true, true),
        (Repeats::AsForEveryEngine, Baseline, false, true),
        (Repeats::WhenAsked, Investigation, true, true),
        (Repeats::WhenAsked, Baseline, true, false),
        (Repeats::EverySeconds(300), Investigation, true, false),
        (Repeats::EverySeconds(300), Baseline, false, false),
        (Repeats::EverySeconds(0), Baseline, true, false),
        (Repeats::AsForEveryEngine, Baseline, true, false),
    ] {
        assert_eq!(fits(repeats, purpose, own), expected, "{repeats:?} {purpose:?} {own}");
    }
    assert_eq!((Repeats::EverySeconds(300).seconds(), Repeats::WhenAsked.seconds()), (Some(300), None));
}

#[test]
fn an_approval_names_its_servers_and_a_read_without_one_says_why() {
    assert_eq!(Approval::Measured([14, 18]).servers(), Some([14, 18]));
    assert_eq!(Approval::WithoutNumbers([14], "approved before").servers(), Some([14]));
    assert_eq!(Approval::<[u32; 1]>::NotYet("not measured yet").servers(), None);
}

/// Two reads of one table. The second one also saves `shared`.
fn decided(saves: Value, shared: Value) -> Vec<String> {
    let mut decisions = Decisions::default();
    let lock = json!({ "mode": "X", "granted": true });
    let lock = json!({ "lock": lock, "session": 57, "ms": 58, "share": 12.0, "pages": [4144, 4145] });
    let captures = vec![json!({ "source": "none" }), json!({ "source": "locks", "rows": [lock] })];
    decisions.played("locks", saves, "session 57 has lock 580 on page 4145, 12 percent, granted: true", captures);
    let captures = vec![json!({ "wait": "LCK_M_X", "rows": [shared] })];
    decisions.played("waits", json!({ "wait": "LCK_M_X" }), "LCK_M_X", captures);
    decisions.broken(["locks", "waits"])
}

#[test]
fn a_read_says_what_only_its_own_recording_leads_to() {
    let none = || json!({});
    for saves in [
        json!({ "session": 57, "lock": { "mode": "X" } }),
        json!({ "lock": { "mode": "X" }, "pages": [4145] }),
        json!([{ "source": "locks" }, { "session": 57 }]),
        json!({ "share": 12.0 }),
    ] {
        assert_eq!(decided(saves, json!({ "session": 57 })), [""; 0]);
    }
    let broken = |saves, shared, why: &str| {
        let broken = decided(saves, shared);
        assert!(
            matches!(&broken[..], [only] if only.starts_with("locks: ") && only.contains(why)),
            "{why}: {broken:?}"
        );
    };
    broken(json!({ "session": 57, "lock": { "mode": "S" } }), none(), "doesn't lead to");
    broken(json!({ "session": 57, "blocker": 58 }), none(), "doesn't lead to");
    broken(json!({ "session": 57, "pages": [4146] }), none(), "doesn't lead to");
    // Both are there, but not in one capture.
    broken(json!([{ "source": "none" }, { "session": 57 }]), none(), "doesn't lead to");
    broken(json!({ "session": 57 }), json!([{ "session": 57 }]), "waits saves this too");
    // The recording says `true`, but so do many others. And it has no 58, only a 580.
    broken(json!({ "lock": { "mode": "X", "granted": true } }), none(), "has no value of");
    broken(json!({ "ms": 58 }), none(), "has no value of");
}

#[test]
fn a_read_that_nothing_played_is_named() {
    assert_eq!(Decisions::default().broken(["locks"]), ["locks: nothing played it"]);
}

const REASON: CatalogKey<'static> = catalog_key!("collection.azure_sql_primary_only");

#[test]
fn only_a_copy_that_says_it_can_not_be_written_is_refused_what_only_the_primary_has() {
    for (on_standby, writable, is_refused) in [
        (OnStandby::Nothing(REASON), Some(false), true),
        (OnStandby::Nothing(REASON), Some(true), false),
        (OnStandby::Nothing(REASON), None, false),
        (OnStandby::WithoutAPart(REASON), Some(false), false),
        (OnStandby::Answers, Some(false), false),
    ] {
        let refusal = on_standby.admits(writable).err().map(|error| error.diagnostic().unwrap().refusal.clone());
        let expected = is_refused.then(|| Some(SourceRefusal::only_on_primary(REASON)));
        assert_eq!(refusal, expected, "{on_standby:?} {writable:?}");
    }
    assert!(OnStandby::Answers.lacks().is_none() && OnStandby::WithoutAPart(REASON).lacks().is_some());
}

#[test]
fn a_copy_has_to_answer_as_its_read_declares() {
    let answered = |complete: bool, rows: Value| {
        let part = (!complete).then_some(SourcePart::Because(WhyPartial::LeftOut));
        let rules = StateSourceCoverage::collected("rules".into(), 1).with_part(part);
        Answered::new(&[rules], rows.as_array().unwrap())
    };
    let primary = answered(true, json!([{"writable": true, "rules": [{"name": "a", "ends": null}]}]));
    let as_much = answered(true, json!([{"writable": false, "rules": [{"name": "b", "ends": 1}]}]));
    let incomplete = answered(false, json!([{"writable": false, "rules": [{"name": "a", "ends": null}]}]));
    let without_a_row = answered(true, json!([]));
    let without_a_rule = answered(true, json!([{"writable": false, "rules": []}]));
    let without_a_name = answered(true, json!([{"writable": false, "rules": [{"name": null, "ends": null}]}]));
    let without_a_column = answered(true, json!([{"writable": false}]));
    let of_another_kind = answered(true, json!([{"writable": 0, "rules": [{"name": "a", "ends": null}]}]));
    let refused = SourceRefusal::only_on_primary(REASON).into_error();
    let failed = culprit_model::Error::new(ErrorCode::Unsupported, "it failed");
    let keeps = |on_standby, copy: Result<&Answered, &culprit_model::Error>| {
        let mut promises = Promises::default();
        promises.on_standby("a read", on_standby, Ok(&primary), copy);
        promises.broken.is_empty()
    };
    let (part, nothing) = (OnStandby::WithoutAPart(REASON), OnStandby::Nothing(REASON));
    for (on_standby, copy, expected) in [
        (OnStandby::Answers, Ok(&primary), true),
        (OnStandby::Answers, Ok(&as_much), true),
        (OnStandby::Answers, Ok(&incomplete), false),
        (OnStandby::Answers, Ok(&without_a_row), false),
        (OnStandby::Answers, Ok(&without_a_rule), false),
        (OnStandby::Answers, Ok(&without_a_name), false),
        (OnStandby::Answers, Ok(&without_a_column), false),
        (OnStandby::Answers, Ok(&of_another_kind), false),
        (OnStandby::Answers, Err(&refused), false),
        (part, Ok(&without_a_rule), true),
        (part, Ok(&as_much), false),
        (part, Err(&refused), false),
        (nothing, Err(&refused), true),
        (nothing, Err(&failed), false),
        (nothing, Ok(&primary), false),
    ] {
        assert_eq!(keeps(on_standby, copy), expected, "{on_standby:?} {copy:?}");
    }
    for (primary, copy, expected) in [(&failed, &failed, true), (&failed, &refused, false)] {
        let mut promises = Promises::default();
        promises.on_standby("a read", nothing, Err(primary), Err(copy));
        assert_eq!(promises.broken.is_empty(), expected, "{primary:?} {copy:?}");
    }
}

/// A person would take what is there for everything.
#[test]
fn a_source_that_lacks_something_has_to_say_why() {
    let whole = StateSourceCoverage::collected("rules".into(), 1);
    let silent = StateSourceCoverage { state: SourceState::Partial, complete_scope: false, ..whole.clone() };
    let explained = StateSourceCoverage::partial("rules".into(), 1, WhyPartial::LeftOut);
    let row = [json!({"name": "a"})];
    for (here, there, wrong) in [
        (&whole, &whole, &[][..]),
        (&explained, &explained, &[]),
        (&silent, &silent, &["a read: rules lacks something"; 2]),
        (&explained, &silent, &["a read: rules lacks something"]),
        (&silent, &explained, &["a read: rules lacks something"]),
    ] {
        let mut promises = Promises::default();
        let [here, there] = [here, there].map(|source| Answered::new([source], &row));
        promises.on_standby("a read", OnStandby::Answers, Ok(&here), Ok(&there));
        let said = promises.broken.iter().zip(wrong).all(|(broken, start)| broken.starts_with(start));
        assert!(said && promises.broken.len() == wrong.len(), "{:?}", promises.broken);
    }
}

/// Stores and saved captures have these numbers.
#[test]
fn the_version_of_a_group_changes_with_every_read_that_comes_goes_or_changes() {
    let group = [("parts", 1), ("merges", 3)];
    assert_eq!(version_of_group(group), 568_639_052);
    let others = [
        vec![("parts", 2), ("merges", 3)],
        vec![("parts", 1)],
        vec![("parts", 1), ("merges", 3), ("replicas", 1)],
        vec![("parts", 1), ("mutations", 3)],
        // The sum of the versions is the same as in the group.
        vec![("parts", 2), ("merges", 2)],
        vec![("parts", 13)],
        vec![],
    ];
    let versions: BTreeSet<_> = others.iter().map(|reads| version_of_group(reads.iter().copied())).collect();
    assert_eq!(versions.len(), others.len());
    assert!(!versions.contains(&version_of_group(group)) && !versions.contains(&0));
}

/// A row that everybody may see without the customer's number in it.
#[derive(Debug)]
struct Partition {
    table: String,
    id: String,
}

impl ReadRow for Partition {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::AfterHiding(|row, hidden| {
        let Some(partition) = row.downcast_mut::<Self>() else { return FactShareDisposition::OutsideSnapshot };
        partition.id = hidden.label("partition", &partition.id);
        FactShareDisposition::Keep
    });
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        Ok(format!("{}/{}", self.table, self.id))
    }

    fn is_valid(&self) -> bool {
        true
    }
}

#[test]
fn a_shared_report_has_a_row_only_after_its_read_has_hidden_what_nobody_else_may_see() {
    let mut hidden = HiddenValues::default();
    let mut partitions = ["events", "orders"].map(|table| Partition { table: table.into(), id: CUSTOMER_VALUE.into() });
    for partition in &mut partitions {
        assert!(matches!(AnyRow::share(partition, &mut hidden), FactShareDisposition::Keep));
    }
    assert_eq!(
        partitions.map(|row| (row.table, row.id)),
        [("events".to_owned(), "[partition]#1".to_owned()), ("orders".to_owned(), "[partition]#1".to_owned()),]
    );
    let mut of_nobody = rule::<NONE>("a rule");
    let shared = of_nobody.read_row_mut().unwrap().share(&mut hidden);
    assert!(matches!(shared, FactShareDisposition::OutsideSnapshot));
}

/// What a scan makes of a capture with these rows, if its read says that a check looks at `rows`.
fn scanned(rows: CheckedRows, facts: &[Fact<NONE>]) -> Result<ScanParts<Fact<NONE>, Infallible>> {
    let read: ScanRead<Fact<NONE>, (), (), Infallible> = ScanRead::themselves(rows);
    let ScanRead::Themselves(rows, explain) = read else { unreachable!() };
    let identity = CaptureIdentity { observation_id: "one".into(), revision: None };
    explain(
        rows,
        &SavedCapture {
            identity: &identity,
            source: &(),
            scope: None,
            settings: &[],
            statements: None,
            before: None,
            rows: facts.iter().enumerate().collect(),
            complete: true,
        },
    )
}

#[test]
fn a_check_gets_each_row_of_a_saved_capture_as_a_scan_reads_it() {
    let (checked, facts) = (CheckedRows::of::<Rule<NONE>>(), [rule("first"), rule("second")]);
    let parts = scanned(checked, &facts).unwrap();
    assert_eq!(parts.about, [("rule first".to_owned(), 0), ("rule second".to_owned(), 1)]);
    assert_eq!(parts.observed, facts.clone().map(|fact| checked.observed(fact).unwrap()));
    assert!(parts.observed.iter().all(|row| row.source == "rules" && row.scope == MeasurementScope::Database));
}

#[test]
fn a_row_of_another_read_is_no_row_that_the_check_looks_at() {
    let other = CheckedRows::of::<Rule<MASKS_NOTHING>>();
    for fact in [rule("first"), Fact::OfAScan] {
        assert!(other.observed(fact.clone()).is_none());
        assert!(fact.read_row().is_none_or(|row| other.subject(row).is_none()));
        assert!(scanned(other, &[fact]).is_err());
    }
    let own = CheckedRows::of::<Rule<NONE>>();
    assert_ne!(other, own);
    assert_eq!(own.subject(rule::<NONE>("first").read_row().unwrap()).as_deref(), Some("rule first"));
}

#[test]
fn an_engine_has_the_source_of_a_checked_read_once() {
    const RULES: Option<CheckedRows> = Some(CheckedRows::of::<Rule<NONE>>());
    const OTHER: Option<CheckedRows> = Some(CheckedRows::of::<Rule<MASKS_NOTHING>>());
    const READS: &[Option<CheckedRows>] = &[None, RULES, OTHER, RULES];
    const OWN: &[Source] = &[source_of("tables"), source_of("other rules")];
    const ALL: [Source; count_with_checked(OWN, READS)] = with_checked(OWN, READS);
    assert_eq!(ALL.map(|source| source.name), ["tables", "other rules", "rules"]);
}

#[test]
fn a_checked_row_names_the_source_of_its_read() {
    let fits = |sources: &'static [&'static str]| {
        std::panic::catch_unwind(|| CheckedRows::of::<Rule<NONE>>().assert_fits(sources)).is_ok()
    };
    assert!(fits(Rules::SOURCES));
    assert!(!fits(&["tables"]));
    assert!(!fits(&["rules", "tables"]));
}
